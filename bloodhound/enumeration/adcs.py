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
import hashlib
import logging
import struct
from ldap3 import BASE, LEVEL
from pyasn1.codec.der import decoder
from pyasn1.error import PyAsn1Error
from pyasn1_modules import rfc5280
from bloodhound.ad.utils import ADUtils
from bloodhound.ad.computer import ADComputer
from bloodhound.ad.caregistry import get_ca_registry_data, get_enrollment_endpoints
from bloodhound.ad.properties import flags_to_string
from bloodhound.enumeration.configuration import ConfigurationEnumerator

"""
Collection of the Active Directory Certificate Services objects in the
configuration partition (CN=Public Key Services)
"""

# Values of the msPKI-Enrollment-Flag attribute
ENROLLMENT_FLAGS = [
    ('NONE', 0x00000000),
    ('INCLUDE_SYMMETRIC_ALGORITHMS', 0x00000001),
    ('PEND_ALL_REQUESTS', 0x00000002),
    ('PUBLISH_TO_KRA_CONTAINER', 0x00000004),
    ('PUBLISH_TO_DS', 0x00000008),
    ('AUTO_ENROLLMENT_CHECK_USER_DS_CERTIFICATE', 0x00000010),
    ('AUTO_ENROLLMENT', 0x00000020),
    ('PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT', 0x00000040),
    ('CT_FLAG_DOMAIN_AUTHENTICATION_NOT_REQUIRED', 0x00000080),
    ('USER_INTERACTION_REQUIRED', 0x00000100),
    ('ADD_TEMPLATE_NAME', 0x00000200),
    ('REMOVE_INVALID_CERTIFICATE_FROM_PERSONAL_STORE', 0x00000400),
    ('ALLOW_ENROLL_ON_BEHALF_OF', 0x00000800),
    ('ADD_OCSP_NOCHECK', 0x00001000),
    ('ENABLE_KEY_REUSE_ON_NT_TOKEN_KEYSET_STORAGE_FULL', 0x00002000),
    ('NOREVOCATIONINFOINISSUEDCERTS', 0x00004000),
    ('INCLUDE_BASIC_CONSTRAINTS_FOR_EE_CERTS', 0x00008000),
    ('ALLOW_PREVIOUS_APPROVAL_KEYBASEDRENEWAL_VALIDATE_REENROLLMENT', 0x00010000),
    ('ISSUANCE_POLICIES_FROM_REQUEST', 0x00020000),
    ('SKIP_AUTO_RENEWAL', 0x00040000),
    ('NO_SECURITY_EXTENSION', 0x00080000),
]

# Values of the msPKI-Certificate-Name-Flag attribute
NAME_FLAGS = [
    ('ENROLLEE_SUPPLIES_SUBJECT', 0x00000001),
    ('ADD_EMAIL', 0x00000002),
    ('ADD_OBJ_GUID', 0x00000004),
    ('OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME', 0x00000008),
    ('ADD_DIRECTORY_PATH', 0x00000100),
    ('ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME', 0x00010000),
    ('SUBJECT_ALT_REQUIRE_DOMAIN_DNS', 0x00400000),
    ('SUBJECT_ALT_REQUIRE_SPN', 0x00800000),
    ('SUBJECT_ALT_REQUIRE_DIRECTORY_GUID', 0x01000000),
    ('SUBJECT_ALT_REQUIRE_UPN', 0x02000000),
    ('SUBJECT_ALT_REQUIRE_EMAIL', 0x04000000),
    ('SUBJECT_ALT_REQUIRE_DNS', 0x08000000),
    ('SUBJECT_REQUIRE_DNS_AS_CN', 0x10000000),
    ('SUBJECT_REQUIRE_EMAIL', 0x20000000),
    ('SUBJECT_REQUIRE_COMMON_NAME', 0x40000000),
    ('SUBJECT_REQUIRE_DIRECTORY_PATH', 0x80000000),
]

# Values of the flags attribute of an Enterprise CA
CA_FLAGS = [
    ('NO_TEMPLATE_SUPPORT', 0x00000001),
    ('SUPPORTS_NT_AUTHENTICATION', 0x00000002),
    ('CA_SUPPORTS_MANUAL_AUTHENTICATION', 0x00000004),
    ('CA_SERVERTYPE_ADVANCED', 0x00000008),
]

# EKUs that can be used for authentication: Client Authentication, Smart Card Logon,
# PKINIT Client Authentication and Any Purpose
AUTHENTICATION_EKUS = ['1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.311.20.2.2', '1.3.6.1.5.2.3.4', '2.5.29.37.0']
# EKUs that can be used for Schannel authentication: Client Authentication and Any Purpose
SCHANNEL_EKUS = ['1.3.6.1.5.5.7.3.2', '2.5.29.37.0']

def convert_pki_period(value):
    """
    Convert a pKIExpirationPeriod or pKIOverlapPeriod value (a negative
    duration in 100 ns intervals) to a string such as "1 year"
    """
    if not value or len(value) != 8:
        return 'Unknown'
    seconds = abs(struct.unpack('<q', value)[0]) // 10000000
    for unit_seconds, unit in ((31536000, 'year'), (2592000, 'month'), (604800, 'week'), (86400, 'day'), (3600, 'hour')):
        if seconds >= unit_seconds and seconds % unit_seconds == 0:
            count = seconds // unit_seconds
            return '%d %s' % (count, unit) if count == 1 else '%d %ss' % (count, unit)
    return ''

def get_certificate_properties(certificate):
    """
    Get the thumbprint and basic constraints of a DER encoded certificate
    """
    thumbprint = hashlib.sha1(certificate).hexdigest().upper()
    props = {
        'certthumbprint': thumbprint,
        'certname': thumbprint,
        'certchain': [thumbprint],
        'hasbasicconstraints': False,
        'basicconstraintpathlength': 0,
    }
    try:
        cert, _ = decoder.decode(certificate, asn1Spec=rfc5280.Certificate())
        extensions = cert['tbsCertificate']['extensions']
        if extensions.isValue:
            for extension in extensions:
                if extension['extnID'] != rfc5280.id_ce_basicConstraints:
                    continue
                constraints, _ = decoder.decode(bytes(extension['extnValue']), asn1Spec=rfc5280.BasicConstraints())
                if constraints['pathLenConstraint'].isValue:
                    props['hasbasicconstraints'] = True
                    props['basicconstraintpathlength'] = int(constraints['pathLenConstraint'])
    except PyAsn1Error:
        logging.debug('Could not parse certificate with thumbprint %s', thumbprint)
    return props

def parse_application_policies(policies, schema_version, has_legacy_provider):
    """
    Get the application policies from msPKI-RA-Application-Policies. Templates with schema
    version 3 and higher store these together with other settings, separated by backticks.
    """
    if not policies or schema_version in (1, 2) or (schema_version == 4 and has_legacy_provider):
        return policies
    parts = policies[0].split('`')
    return [parts[index + 2] for index in range(0, len(parts) - 2, 3)
            if parts[index].lower() == 'mspki-ra-application-policies']

class ADCSEnumerator(ConfigurationEnumerator):
    """
    Class to enumerate the AD CS objects: certificate templates, Enterprise CAs,
    root CAs, AIA CAs, the NTAuth store and issuance policies.
    """
    def get_hosting_computer(self, hostname):
        """
        Get the SID of the computer account of a CA server
        """
        if not hostname:
            return None
        samname = hostname.split('.')[0] + '$'
        for entry in self.addomain.objectresolver.resolve_samname(samname) or []:
            if ADUtils.ldap2domain(ADUtils.get_entry_property(entry, 'distinguishedName')).lower() == hostname.split('.', 1)[-1].lower():
                return ADUtils.get_entry_property(entry, 'objectSid')
        logging.debug('Could not resolve CA host %s', hostname)
        return None

    def get_aia_cas(self, base):
        aia_cas = []
        for entry in self.search('(objectClass=certificationAuthority)', ['cACertificate', 'crossCertificatePair'], 'CN=AIA,' + base, LEVEL):
            data = self.get_base_object(entry, 'aiaca')
            cross_certificates = ADUtils.get_entry_property(entry, 'crossCertificatePair', [], raw=True)
            data['Properties']['crosscertificatepair'] = [base64.b64encode(cert).decode('ascii') for cert in cross_certificates]
            data['Properties']['hascrosscertificatepair'] = len(cross_certificates) > 0
            certificate = ADUtils.get_entry_property(entry, 'cACertificate', raw=True)
            if certificate:
                data['Properties'].update(get_certificate_properties(certificate))
            aia_cas.append(data)
        return aia_cas

    def get_root_cas(self, base):
        root_cas = []
        for entry in self.search('(objectClass=certificationAuthority)', ['cACertificate'], 'CN=Certification Authorities,' + base, LEVEL):
            data = self.get_base_object(entry, 'rootca')
            data['DomainSID'] = self.domainsid
            certificate = ADUtils.get_entry_property(entry, 'cACertificate', raw=True)
            if certificate:
                data['Properties'].update(get_certificate_properties(certificate))
            root_cas.append(data)
        return root_cas

    def get_ntauth_stores(self, base):
        stores = []
        for entry in self.search('(objectClass=certificationAuthority)', ['cACertificate'], 'CN=NTAuthCertificates,' + base, BASE):
            data = self.get_base_object(entry, 'ntauthstore')
            data['DomainSID'] = self.domainsid
            certificates = ADUtils.get_entry_property(entry, 'cACertificate', [], raw=True)
            data['Properties']['certthumbprints'] = [hashlib.sha1(cert).hexdigest().upper() for cert in certificates]
            stores.append(data)
        return stores

    def get_enterprise_cas(self, base, templates):
        # Templates are published on a CA by name
        template_ids = {template['Properties']['name'].split('@')[0]: template['ObjectIdentifier'] for template in templates}
        enterprise_cas = []
        for entry in self.search('(objectClass=pKIEnrollmentService)', ['cACertificate', 'dNSHostName', 'flags', 'certificateTemplates'],
                                 'CN=Enrollment Services,' + base, LEVEL):
            data = self.get_base_object(entry, 'enterpriseca')
            props = data['Properties']
            props['flags'] = flags_to_string(ADUtils.get_entry_property(entry, 'flags', 0), CA_FLAGS)
            props['caname'] = ADUtils.get_entry_property(entry, 'name')
            props['dnshostname'] = ADUtils.get_entry_property(entry, 'dNSHostName')
            certificate = ADUtils.get_entry_property(entry, 'cACertificate', raw=True)
            if certificate:
                props.update(get_certificate_properties(certificate))
            data['EnabledCertTemplates'] = []
            props['unresolvedpublishedtemplates'] = []
            for template_name in ADUtils.get_entry_property(entry, 'certificateTemplates', []):
                if template_name.upper() in template_ids:
                    data['EnabledCertTemplates'].append({
                        'ObjectIdentifier': template_ids[template_name.upper()],
                        'ObjectType': 'CertTemplate'
                    })
                else:
                    props['unresolvedpublishedtemplates'].append(template_name)
            data['HostingComputer'] = self.get_hosting_computer(props['dnshostname'])
            if 'caregistry' in self.collect:
                self.add_ca_server_data(data, template_ids)
            enterprise_cas.append(data)
        return enterprise_cas

    def add_ca_server_data(self, data, templates):
        """
        Add the configuration of the CA that is read from the CA server itself:
        the registry and the web enrollment endpoints
        """
        props = data['Properties']
        computer = ADComputer(hostname=props['dnshostname'], ad=self.addomain, addc=self.addc, objectsid=data['HostingComputer'])
        if not computer.try_connect():
            # The registry values are reported as not collected
            computer.permanentfailure = True
        # On DCs the local groups are the domain groups
        is_dc = any(ADUtils.get_entry_property(dc, 'objectSid') == data['HostingComputer'] for dc in self.addc.get_domain_controllers())
        machine_sid = None if is_dc or computer.permanentfailure else computer.rpc_get_machine_sid()
        registry_data = get_ca_registry_data(computer, props['caname'], is_dc, machine_sid, templates)
        computer.rpc_close()
        data['CARegistryData'] = registry_data
        props['casecuritycollected'] = registry_data['CASecurity']['Collected']
        props['enrollmentagentrestrictionscollected'] = registry_data['EnrollmentAgentRestrictions']['Collected']
        props['isuserspecifiessanenabledcollected'] = registry_data['IsUserSpecifiesSanEnabled']['Collected']
        props['roleseparationenabledcollected'] = registry_data['RoleSeparationEnabled']['Collected']
        props['disabledextensionscollected'] = registry_data['DisabledExtensions']['Collected']
        props['rpcencryptioncollected'] = registry_data['RPCEncryptionEnforced']['Collected']
        data['HttpEnrollmentEndpoints'] = []
        if computer.addr:
            data['HttpEnrollmentEndpoints'] = get_enrollment_endpoints(self.addomain.auth, computer.addr, props['dnshostname'], props['caname'])

    def get_cert_templates(self, base):
        templates = []
        attributes = ['displayName', 'msPKI-Cert-Template-OID', 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag',
                      'msPKI-RA-Signature', 'msPKI-Certificate-Application-Policy', 'msPKI-Certificate-Policy',
                      'msPKI-RA-Application-Policies', 'msPKI-RA-Policies', 'pKIExtendedKeyUsage', 'pKIExpirationPeriod',
                      'pKIOverlapPeriod', 'msPKI-Template-Schema-Version', 'msPKI-Private-Key-Flag']
        for entry in self.search('(objectClass=pKICertificateTemplate)', attributes, 'CN=Certificate Templates,' + base, LEVEL):
            data = self.get_base_object(entry, 'certtemplate')
            schema_version = ADUtils.get_entry_property(entry, 'msPKI-Template-Schema-Version', 1)
            name_flags = ADUtils.get_entry_property(entry, 'msPKI-Certificate-Name-Flag', 0) & 0xFFFFFFFF
            enrollment_flags = ADUtils.get_entry_property(entry, 'msPKI-Enrollment-Flag', 0) & 0xFFFFFFFF
            private_key_flags = ADUtils.get_entry_property(entry, 'msPKI-Private-Key-Flag', 0) & 0xFFFFFFFF
            ekus = ADUtils.get_entry_property(entry, 'pKIExtendedKeyUsage', [])
            application_policy = ADUtils.get_entry_property(entry, 'msPKI-Certificate-Application-Policy', [])
            # Schema version 1 templates do not have application policies
            if schema_version == 1 and ekus:
                effective_ekus = ekus
            else:
                effective_ekus = application_policy
            data['Properties'].update({
                'validityperiod': convert_pki_period(ADUtils.get_entry_property(entry, 'pKIExpirationPeriod', raw=True)),
                'renewalperiod': convert_pki_period(ADUtils.get_entry_property(entry, 'pKIOverlapPeriod', raw=True)),
                'schemaversion': schema_version,
                'displayname': ADUtils.get_entry_property(entry, 'displayName', ''),
                'oid': ADUtils.get_entry_property(entry, 'msPKI-Cert-Template-OID', ''),
                'enrollmentflag': flags_to_string(enrollment_flags, ENROLLMENT_FLAGS),
                'requiresmanagerapproval': enrollment_flags & 0x00000002 == 0x00000002,
                'nosecurityextension': enrollment_flags & 0x00080000 == 0x00080000,
                'certificatenameflag': flags_to_string(name_flags, NAME_FLAGS),
                'enrolleesuppliessubject': name_flags & 0x00000001 == 0x00000001,
                'subjectaltrequireupn': name_flags & 0x02000000 == 0x02000000,
                'subjectaltrequiredns': name_flags & 0x08000000 == 0x08000000,
                'subjectaltrequiredomaindns': name_flags & 0x00400000 == 0x00400000,
                'subjectaltrequireemail': name_flags & 0x04000000 == 0x04000000,
                'subjectaltrequirespn': name_flags & 0x00800000 == 0x00800000,
                'subjectrequireemail': name_flags & 0x20000000 == 0x20000000,
                'ekus': ekus,
                'certificateapplicationpolicy': application_policy,
                'certificatepolicy': ADUtils.get_entry_property(entry, 'msPKI-Certificate-Policy', []),
                'authorizedsignatures': ADUtils.get_entry_property(entry, 'msPKI-RA-Signature', 0),
                'applicationpolicies': parse_application_policies(ADUtils.get_entry_property(entry, 'msPKI-RA-Application-Policies', []),
                                                                  schema_version, private_key_flags & 0x00000100 == 0x00000100),
                'issuancepolicies': ADUtils.get_entry_property(entry, 'msPKI-RA-Policies', []),
                'effectiveekus': effective_ekus,
                # Templates without EKUs can be used for any purpose
                'authenticationenabled': not effective_ekus or any(eku in AUTHENTICATION_EKUS for eku in effective_ekus),
                'schannelauthenticationenabled': not effective_ekus or any(eku in SCHANNEL_EKUS for eku in effective_ekus),
            })
            templates.append(data)
        return templates

    def get_issuance_policies(self, base):
        policies = []
        # Issuance policies are OID objects with flags 2, the other OID objects are for templates and application policies
        for entry in self.search('(&(objectClass=msPKI-Enterprise-Oid)(flags=2))', ['displayName', 'msPKI-Cert-Template-OID', 'msDS-OIDToGroupLink'],
                                 'CN=OID,' + base, LEVEL):
            data = self.get_base_object(entry, 'issuancepolicy')
            data['Properties']['name'] = ('%s@%s' % (ADUtils.get_entry_property(entry, 'displayName'), self.domain)).upper()
            data['Properties']['displayname'] = ADUtils.get_entry_property(entry, 'displayName', '')
            data['Properties']['certtemplateoid'] = ADUtils.get_entry_property(entry, 'msPKI-Cert-Template-OID', '')
            data['GroupLink'] = {'ObjectIdentifier': None, 'ObjectType': 'Base'}
            group_dn = ADUtils.get_entry_property(entry, 'msDS-OIDToGroupLink')
            if group_dn:
                group = self.addomain.get_dn_from_cache_or_ldap(group_dn)
                if group:
                    data['GroupLink'] = group
                    data['Properties']['oidgrouplink'] = group['ObjectIdentifier']
            policies.append(data)
        return policies

    def enumerate_adcs(self, timestamp="", fileNamePrefix=""):
        base = 'CN=Public Key Services,CN=Services,%s' % self.addc.get_configuration_naming_context()
        templates = self.get_cert_templates(base)
        objects = {
            'aiacas': self.get_aia_cas(base),
            'rootcas': self.get_root_cas(base),
            'enterprisecas': self.get_enterprise_cas(base, templates),
            'ntauthstores': self.get_ntauth_stores(base),
            'certtemplates': templates,
            'issuancepolicies': self.get_issuance_policies(base),
        }
        self.write_objects(objects, timestamp, fileNamePrefix)
