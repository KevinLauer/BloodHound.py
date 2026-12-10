####################
#
# Copyright (c) 2018 Fox-IT
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
####################
import base64
import logging
import socket
import ssl
import struct
import http.client
from binascii import unhexlify
from impacket.ldap import ldaptypes
from impacket.ntlm import getNTLMSSPType1, getNTLMSSPType3
from bloodhound.ad.registry import RegistrySession, registry_result

"""
Collection of the configuration of Enterprise CAs from the registry of the CA server, and
of the web enrollment endpoints of the CA (relevant for NTLM relay attacks / ESC8)
"""

CA_CONFIGURATION = r'SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\%s'
DEFAULT_POLICY_MODULE = 'CertificateAuthority_MicrosoftDefault.Policy'

# Rights of the CertificationAuthorityRights enum
CA_RIGHTS = [
    ('ManageCA', 0x00000001),
    ('ManageCertificates', 0x00000002),
    ('Enroll', 0x00000200),
]
EDITF_ATTRIBUTESUBJECTALTNAME2 = 0x00040000
IF_ENFORCEENCRYPTICERTREQUEST = 0x00000200
IGNORED_SIDS = ['S-1-3-0', 'S-1-5-18', 'S-1-5-10']

# .NET AceType names of the ACEs in the enrollment agent rights
ACE_TYPE_NAMES = {
    'ACCESS_ALLOWED_CALLBACK_ACE': 'AccessAllowedCallback',
    'ACCESS_ALLOWED_CALLBACK_OBJECT_ACE': 'AccessAllowedCallbackObject',
}

def get_ca_registry_data(computer, ca_name, is_dc, machine_sid, templates):
    """
    Read the security and configuration of a CA from the registry of the CA server.
    templates is a dict of template name -> template object identifier.
    """
    ca_key = CA_CONFIGURATION % ca_name
    with RegistrySession(computer) as registry:
        security = registry.read_value(ca_key, 'Security')
        agent_rights = registry.read_value(ca_key, 'EnrollmentAgentRights')
        role_separation = registry.read_value(ca_key, 'RoleSeparationEnabled', 0)
        interface_flags = registry.read_value(ca_key, 'InterfaceFlags', 0)
        policy_module = registry.read_value(ca_key + r'\PolicyModules', 'Active', DEFAULT_POLICY_MODULE)
        policy_key = '%s\\PolicyModules\\%s' % (ca_key, policy_module['Value'] or DEFAULT_POLICY_MODULE)
        edit_flags = registry.read_value(policy_key, 'EditFlags', 0)
        disabled_extensions = registry.read_value(policy_key, 'DisableExtensionList')

    def resolve(sid):
        if machine_sid and sid.startswith(machine_sid + '-'):
            return {'ObjectIdentifier': '%s-%s' % (computer.objectsid, sid.split('-')[-1]), 'ObjectType': 'ADLocalGroup'}
        return computer.get_local_principal(sid, is_dc) or {'ObjectIdentifier': sid, 'ObjectType': 'Base'}

    def flag_result(result, flag):
        if not result['Collected']:
            return result
        return registry_result(result['Value'] & flag == flag)

    ca_security = {'Data': [], 'Collected': security['Collected'], 'FailureReason': security['FailureReason']}
    if security['Value']:
        ca_security['Data'] = get_ca_security(security['Value'], resolve)
    restrictions = {'Restrictions': [], 'Collected': agent_rights['Collected'], 'FailureReason': agent_rights['FailureReason']}
    if agent_rights['Value']:
        restrictions['Restrictions'] = get_enrollment_agent_restrictions(agent_rights['Value'], resolve, templates)
    extensions = {'Data': [], 'Collected': disabled_extensions['Collected'], 'FailureReason': disabled_extensions['FailureReason']}
    if disabled_extensions['Value']:
        extensions['Data'] = [extension for extension in disabled_extensions['Value'].split('\x00') if extension]
    return {
        'CASecurity': ca_security,
        'EnrollmentAgentRestrictions': restrictions,
        'IsUserSpecifiesSanEnabled': flag_result(edit_flags, EDITF_ATTRIBUTESUBJECTALTNAME2),
        'RoleSeparationEnabled': flag_result(role_separation, 1),
        'RPCEncryptionEnforced': flag_result(interface_flags, IF_ENFORCEENCRYPTICERTREQUEST),
        'DisabledExtensions': extensions,
    }

def get_ca_ace(principal, right):
    return {
        'PrincipalSID': principal['ObjectIdentifier'],
        'PrincipalType': principal['ObjectType'],
        'RightName': right,
        'IsInherited': False,
        'InheritanceHash': None,
        'IsPermissionForOwnerRightsSid': False,
        'IsInheritedPermissionForOwnerRightsSid': False,
    }

def get_ca_security(data, resolve):
    """
    Get the rights on the CA from the security descriptor in the registry
    """
    aces = []
    sd = ldaptypes.SR_SECURITY_DESCRIPTOR(data=data)
    owner = sd['OwnerSid'].formatCanonical()
    if owner not in IGNORED_SIDS:
        aces.append(get_ca_ace(resolve(owner), 'Owns'))
    for ace in sd['Dacl'].aces:
        sid = ace['Ace']['Sid'].formatCanonical()
        if ace['AceType'] != ldaptypes.ACCESS_ALLOWED_ACE.ACE_TYPE or sid in IGNORED_SIDS:
            continue
        for right, flag in CA_RIGHTS:
            if ace['Ace']['Mask']['Mask'] & flag:
                aces.append(get_ca_ace(resolve(sid), right))
    return aces

def get_enrollment_agent_restrictions(data, resolve, templates):
    """
    Get the enrollment agent restrictions from the EnrollmentAgentRights security descriptor. Each ACE
    contains the principals that the agent can enroll for, and optionally the template it applies to.
    """
    restrictions = []
    sd = ldaptypes.SR_SECURITY_DESCRIPTOR(data=data)
    for ace in sd['Dacl'].aces:
        if ace['TypeName'] not in ACE_TYPE_NAMES:
            continue
        application_data = ace['Ace']['ApplicationData']
        sid_count = struct.unpack('<I', application_data[:4])[0]
        index = 4
        targets = []
        for _ in range(sid_count):
            sid = ldaptypes.LDAP_SID(data=application_data[index:])
            index += len(sid.getData())
            targets.append(resolve(sid.formatCanonical()))
        restriction = {
            'AccessType': ACE_TYPE_NAMES[ace['TypeName']],
            'Agent': resolve(ace['Ace']['Sid'].formatCanonical()),
            'Targets': targets,
            'Template': None,
            'AllTemplates': index >= len(application_data),
        }
        if not restriction['AllTemplates']:
            # The template name is a null terminated UTF-16 string
            name = application_data[index:].decode('utf-16le').rstrip('\x00')
            if name.upper() not in templates:
                logging.debug('Could not resolve template %s in enrollment agent restrictions', name)
                continue
            restriction['Template'] = {'ObjectIdentifier': templates[name.upper()], 'ObjectType': 'CertTemplate'}
        restrictions.append(restriction)
    return restrictions

def http_request(address, hostname, port, secure, path, headers, connection=None):
    """
    Perform a GET request, reusing the connection if given since NTLM authentication
    is bound to the connection. Returns the connection and the response.
    """
    if connection is None:
        sock = socket.create_connection((address, port), timeout=5)
        if secure:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=hostname)
        connection = http.client.HTTPConnection(hostname, port, timeout=5)
        connection.sock = sock
    connection.request('GET', path, headers=headers)
    response = connection.getresponse()
    response.read()
    return connection, response

def scan_enrollment_endpoint(auth, address, url, endpoint_type):
    """
    Check if a web enrollment endpoint accepts NTLM authentication, like SharpHound does.
    Over HTTPS invalid channel binding information is sent, so that the endpoint is only
    accessible if channel binding (EPA) is not required.
    """
    secure = url.startswith('https')
    hostname, path = url.split('/', 3)[2], '/' + url.split('/', 3)[3]
    result = {
        'Url': url,
        'Type': endpoint_type,
        'Status': None,
        'ADCSWebEnrollmentHTTP': False,
        'ADCSWebEnrollmentHTTPS': False,
        'ADCSWebEnrollmentEPA': False,
    }
    try:
        connection, response = http_request(address, hostname, 443 if secure else 80, secure, path, {})
    except (OSError, http.client.HTTPException):
        result['Status'] = 'NotVulnerable_PortInaccessible'
        return {'Result': result, 'Collected': True, 'FailureReason': None}
    try:
        if response.status == 403:
            result['Status'] = 'NotVulnerable_PathForbidden'
        elif response.status == 500:
            result['Status'] = 'NotVulnerable_PathNotFound'
        elif response.status != 401:
            return {'Result': None, 'Collected': False, 'FailureReason': 'Unexpected status code %d for %s' % (response.status, url)}
        else:
            schemes = [header.split(' ')[0] for header in response.headers.get_all('WWW-Authenticate', [])]
            scheme = 'NTLM' if 'NTLM' in schemes else 'Negotiate' if 'Negotiate' in schemes else None
            challenge = None
            if scheme:
                type1 = getNTLMSSPType1('', auth.userdomain, signingRequired=False)
                headers = {'Authorization': '%s %s' % (scheme, base64.b64encode(type1.getData()).decode())}
                connection, response = http_request(address, hostname, None, secure, path, headers, connection)
                for header in response.headers.get_all('WWW-Authenticate', []):
                    if header.startswith(scheme + ' '):
                        challenge = base64.b64decode(header.split(' ', 1)[1])
            if not challenge:
                result['Status'] = 'NotVulnerable_NoNtlmChallenge'
            else:
                lm_hash = unhexlify(auth.lm_hash) if auth.lm_hash else ''
                nt_hash = unhexlify(auth.nt_hash) if auth.nt_hash else ''
                type3, _ = getNTLMSSPType3(type1, challenge, auth.username, auth.password, auth.userdomain, lm_hash, nt_hash,
                                           channel_binding_value=b'\x00' * 16 if secure else b'', service='HTTP')
                headers = {'Authorization': '%s %s' % (scheme, base64.b64encode(type3.getData()).decode())}
                connection, response = http_request(address, hostname, None, secure, path, headers, connection)
                if response.status == 200:
                    if secure:
                        result['Status'] = 'Vulnerable_NtlmHttpsNoChannelBinding'
                        result['ADCSWebEnrollmentHTTPS'] = True
                    else:
                        result['Status'] = 'Vulnerable_NtlmHttpEndpoint'
                        result['ADCSWebEnrollmentHTTP'] = True
                elif response.status == 401 and secure:
                    result['Status'] = 'NotVulnerable_NtlmChannelBindingRequired'
                    result['ADCSWebEnrollmentHTTPS'] = True
                    result['ADCSWebEnrollmentEPA'] = True
                elif response.status == 403:
                    result['Status'] = 'NotVulnerable_PathForbidden'
                else:
                    return {'Result': None, 'Collected': False, 'FailureReason': 'Unexpected status code %d after authenticating to %s' % (response.status, url)}
    except (OSError, http.client.HTTPException) as e:
        return {'Result': None, 'Collected': False, 'FailureReason': 'Error while checking %s: %s' % (url, e)}
    finally:
        connection.close()
    return {'Result': result, 'Collected': True, 'FailureReason': None}

def get_enrollment_endpoints(auth, address, hostname, ca_name):
    endpoints = []
    for url, endpoint_type in (('http://%s/certsrv/', 'WebEnrollmentApplication'),
                               ('https://%s/certsrv/', 'WebEnrollmentApplication'),
                               ('http://%%s/%s_CES_Kerberos/service.svc' % ca_name, 'EnrollmentWebService'),
                               ('https://%%s/%s_CES_Kerberos/service.svc' % ca_name, 'EnrollmentWebService')):
        endpoints.append(scan_enrollment_endpoint(auth, address, url % hostname, endpoint_type))
    return endpoints
