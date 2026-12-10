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

import logging
import traceback
import time
import re
import ssl
from binascii import unhexlify
from ldap3 import Server, Connection, Tls, NONE
from ldap3.protocol.rfc4511 import BindRequest, Version, AuthenticationChoice, SicilyNegotiate, SicilyResponse
from impacket.dcerpc.v5 import transport, samr, srvs, lsat, lsad, nrpc, wkst, scmr, tsch, rrp
from impacket.dcerpc.v5.rpcrt import DCERPCException, RPC_C_AUTHN_LEVEL_PKT_INTEGRITY
from impacket.dcerpc.v5.ndr import NULL
from impacket.dcerpc.v5.dtypes import RPC_SID, MAXIMUM_ALLOWED
from impacket.nmb import NetBIOSTimeout, NetBIOSError
from impacket.ntlm import getNTLMSSPType1, getNTLMSSPType3
from bloodhound.ad.utils import ADUtils, AceResolver
from bloodhound.enumeration.acls import parse_binary_acl, parse_allowed_principals, get_owner_rights_properties
from bloodhound.ad.structures import LDAP_SID
from bloodhound.ad.registry import RegistrySession
from impacket.smb3 import SMB3
from impacket.smb import SMB
from impacket.smbconnection import SessionError
from impacket import smb
from impacket.smb3structs import SMB2_DIALECT_21, SMB2_NEGOTIATE_SIGNING_REQUIRED
from impacket.nt_errors import STATUS_ACCESS_DENIED, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_NO_MORE_ENTRIES, STATUS_SOME_NOT_MAPPED
# Try to import exceptions here, if this does not succeed, then impacket version is too old
try:
    HostnameValidationExceptions = (SMB3.HostnameValidationException, SMB.HostnameValidationException)
except AttributeError:
    HostnameValidationExceptions = ()

# SIDs that are ignored in local groups and user rights, like SharpHound does
FILTERED_LOCAL_SIDS = ['S-1-0', 'S-1-0-0', 'S-1-2', 'S-1-2-0', 'S-1-2-1', 'S-1-5-3', 'S-1-5-4', 'S-1-5-6',
                       'S-1-5-17', 'S-1-5-18', 'S-1-5-19', 'S-1-5-20']
FILTERED_LOCAL_SID_PREFIXES = ('S-1-5-80', 'S-1-5-82', 'S-1-5-90', 'S-1-5-96')

class ADComputer(object):
    """
    Computer connected to Active Directory
    """
    def __init__(self, hostname=None, samname=None, ad=None, addc=None, objectsid=None):
        self.ad = ad
        self.addc = addc
        self.samname = samname
        self.rpc = None
        self.dce = None
        self.admins = []
        self.dcom = []
        self.rdp = []
        self.psremote = []
        self.trusts = []
        self.services = []
        self.sessions = []
        self.loggedon = []
        self.registry_sessions = []
        self.addr = None
        self.smbconnection = None
        self.TGS = None
        # The SID of the local domain
        self.sid = None
        # The SID within the domain
        self.objectsid = objectsid
        self.primarygroup = None
        if addc:
            self.aceresolver = AceResolver(ad, ad.objectresolver)
            # Which auth methods to try for this host
            self.auth_method = self.ad.auth.auth_method
        # Did connecting to this host fail before?
        self.permanentfailure = False
        # Process invalid hosts
        if not hostname:
            self.hostname = '%s.%s' % (samname[:-1].upper(), self.ad.domain.upper())
        else:
            self.hostname = hostname
        # Group RID to name mapping
        self.groupmapping = {}
        # Domain controller information
        self.dcregistry = {
            'CertificateMappingMethods': None,
            'StrongCertificateBindingEnforcement': None,
            'VulnerableNetlogonSecurityDescriptor': None
        }
        self.ldap_services = {}
        # Host information, collected with the NTLMRegistry, SmbInfo and WebClientService methods
        self.ntlm_registry = None
        self.smb_info = None
        self.webclient_running = None
        self.user_rights = []

    def get_bloodhound_data(self, entry, collect, skip_acl=False):
        uac = ADUtils.get_user_account_control(entry)
        data = {
            'ObjectIdentifier': self.objectsid,
            'AllowedToAct': [],
            'PrimaryGroupSID': self.primarygroup,
            'ContainedBy': None,
            'DumpSMSAPassword': [],
            'DomainSID': self.ad.domain_object.sid,
            'IsDC': uac['isdc'],
            'UnconstrainedDelegation': uac['unconstraineddelegation'],
            'NtlmSessions': None,
            'Properties': {
                'name': self.hostname.upper(),
                'domainsid': self.ad.domain_object.sid,
                'domain': self.ad.domain.upper(),
                'highvalue': False,
                'distinguishedname': ADUtils.get_entry_property(entry, 'distinguishedName').upper()
            },
            # Old format - to be removed
            # 'LocalAdmins': {
            #     'Collected': 'localadmin' in collect and not self.permanentfailure,
            #     'FailureReason': None,
            #     'Results': self.admins,
            # },
            # 'PSRemoteUsers': {
            #     'Collected': 'psremote' in collect and not self.permanentfailure,
            #     'FailureReason': None,
            #     'Results': self.psremote
            # },
            # 'RemoteDesktopUsers': {
            #     'Collected': 'rdp' in collect and not self.permanentfailure,
            #     'FailureReason': None,
            #     'Results': self.rdp
            # },
            # 'DcomUsers': {
            #     'Collected': 'dcom' in collect and not self.permanentfailure,
            #     'FailureReason': None,
            #     'Results': self.dcom
            # },
            # New groups format, filed in below
            'LocalGroups': [],
            'UserRights': self.user_rights,
            'AllowedToDelegate': [],
            'Sessions': {
                'Collected': 'session' in collect and not self.permanentfailure,
                'FailureReason': None,
                'Results': self.sessions
            },
            'PrivilegedSessions': {
                'Collected': 'loggedon' in collect and not self.permanentfailure,
                'FailureReason': None,
                'Results': self.loggedon
            },
            'RegistrySessions': {
                'Collected': 'loggedon' in collect and not self.permanentfailure,
                'FailureReason': None,
                'Results': self.registry_sessions
            },
            'Aces': [],
            'HasSIDHistory': [],
            'IsDeleted': ADUtils.get_entry_property(entry, 'isDeleted', default=False),
            'Status': None,
            'DCRegistryData': self.dcregistry,
            'NTLMRegistryData': self.ntlm_registry,
            'SmbInfo': self.smb_info,
            'IsWebClientRunning': self.webclient_running,
        }

        props = data['Properties']
        props.update(self.ldap_services)
        if 'container' in collect:
            data['ContainedBy'] = self.ad.get_parent_object(ADUtils.get_entry_property(entry, 'distinguishedName', ''))
        props['unconstraineddelegation'] = uac['unconstraineddelegation']
        props['enabled'] = uac['enabled']
        props['trustedtoauth'] = uac['trustedtoauth']
        props['samaccountname'] = ADUtils.get_entry_property(entry, 'sAMAccountName')

        if 'objectprops' in collect or 'acl' in collect:
            props['haslaps'] = bool(ADUtils.get_entry_property(entry, 'ms-mcs-admpwdexpirationtime', 0) or ADUtils.get_entry_property(entry, 'mslaps-passwordexpirationtime', 0))

        if 'objectprops' in collect:
            props.update(ADUtils.get_common_properties(entry))
            props['isdc'] = uac['isdc']
            props['isreadonlydc'] = uac['isreadonlydc']
            props['encryptedtextpwdallowed'] = uac['encryptedtextpwdallowed']
            props['usedeskeyonly'] = uac['usedeskeyonly']
            props['logonscriptenabled'] = uac['logonscriptenabled']
            props['lockedout'] = uac['lockedout']
            props['passwordexpired'] = uac['passwordexpired']
            props['useraccountcontrol'] = uac['useraccountcontrol']
            props['supportedencryptiontypes'] = ADUtils.get_encryption_types(entry)
            props['admincount'] = ADUtils.get_entry_property(entry, 'adminCount', 0) == 1
            props['lastlogon'] = ADUtils.win_timestamp_to_unix(
                ADUtils.get_entry_property(entry, 'lastlogon', default=-1, raw=True)
            )
            props['lastlogontimestamp'] = ADUtils.win_timestamp_to_unix(
                ADUtils.get_entry_property(entry, 'lastlogontimestamp', default=-1, raw=True)
            )
            props['pwdlastset'] = ADUtils.win_timestamp_to_unix(
                ADUtils.get_entry_property(entry, 'pwdLastSet', default=-1, raw=True)
            )
            props['serviceprincipalnames'] = ADUtils.get_entry_property(entry, 'servicePrincipalName', [])
            props['email'] = ADUtils.get_entry_property(entry, 'mail')

            osname = ADUtils.get_entry_property(entry, 'operatingSystem')
            osservicepack = ADUtils.get_entry_property(entry, 'operatingSystemServicePack')
            osversion = ADUtils.get_entry_property(entry, 'operatingSystemVersion')
            # Add SP to OS if specified
            props['operatingsystem'] = '%s %s' % (osname, osservicepack) if osservicepack else osname
            props['operatingsystemname'] = osname
            props['operatingsystemservicepack'] = osservicepack
            props['operatingsystemversion'] = osversion

            props['sidhistory'] = [LDAP_SID(bsid).formatCanonical() for bsid in ADUtils.get_entry_property(entry, 'sIDHistory', [])]
            delegatehosts = ADUtils.get_entry_property(entry, 'msDS-AllowedToDelegateTo', [])
            delegatehosts_cache = []
            # Multiple SPNs can point to the same object, only add it once
            delegate_sids = set()
            for host in delegatehosts:
                try:
                    target = host.split('/')[1].split(':')[0]
                except IndexError:
                    logging.warning('Invalid delegation target: %s', host)
                    continue
                try:
                    object_sid = self.ad.computersidcache.get(target.lower())
                    if object_sid in delegate_sids:
                        continue
                    delegate_sids.add(object_sid)
                    data['AllowedToDelegate'].append({
                        'ObjectIdentifier': object_sid,
                        'ObjectType': ADUtils.resolve_ad_entry(
                            self.ad.objectresolver.resolve_sid(object_sid)
                        )['type'],
                    })
                except KeyError:
                    object_sam = target.upper().split(".")[0].split("\\")[0]
                    if object_sam in delegatehosts_cache:
                        continue
                    delegatehosts_cache.append(object_sam)
                    object_entry = self.ad.objectresolver.resolve_samname(object_sam)
                    if not object_entry:
                        object_entry = self.ad.objectresolver.resolve_samname(object_sam + '$')
                    if not object_entry:
                        object_entry = self.ad.objectresolver.resolve_samname(object_sam + '*', allow_filter=True)
                    if object_entry:
                        if len(object_entry) > 1:
                            object_resolved = None
                            for object_entry_instance in object_entry:
                                sam = ADUtils.get_entry_property(object_entry_instance, 'sAMAccountName')
                                if not sam:
                                    continue
                                if sam.lower() == object_sam.lower() or f"{sam}$".lower() == object_sam.lower():
                                    # Best match
                                    object_resolved = ADUtils.resolve_ad_entry(object_entry_instance)
                                    break
                            # No match? Then pick first one and hope for the best
                            if not object_resolved:
                                object_resolved = ADUtils.resolve_ad_entry(object_entry[0])
                        else:
                            object_resolved = ADUtils.resolve_ad_entry(object_entry[0])
                        if object_resolved['objectid'] in delegate_sids:
                            continue
                        delegate_sids.add(object_resolved['objectid'])
                        data['AllowedToDelegate'].append({
                            'ObjectIdentifier': object_resolved['objectid'],
                            'ObjectType': object_resolved['type'],
                        })
            if len(delegatehosts) > 0:
                props['allowedtodelegate'] = delegatehosts

            # Process resource-based constrained delegation
            aces = parse_allowed_principals(ADUtils.get_entry_property(entry, 'msDS-AllowedToActOnBehalfOfOtherIdentity', raw=True),
                                            'AllowedToAct')
            for delegated in self.aceresolver.resolve_aces(aces):
                data['AllowedToAct'].append({'ObjectIdentifier': delegated['PrincipalSID'], 'ObjectType': delegated['PrincipalType']})

            # Standalone managed service accounts installed on this computer, which can read their password
            for service_account in ADUtils.get_entry_property(entry, 'msDS-HostServiceAccount', []):
                principal = self.ad.get_dn_from_cache_or_ldap(service_account)
                if principal:
                    data['DumpSMSAPassword'].append(principal)

        # new local groups logic
        lgroups = {
            'localadmin': (544, self.admins),
            'psremote': (580, self.psremote),
            'rdp': (555, self.rdp),
            'dcom': (562, self.dcom),
        }
        for collection, cdata in lgroups.items():
            rid, results = cdata
            if not (collection in collect and not self.permanentfailure):
                # Skip groups we didn't collect
                continue
            if self.primarygroup.endswith('-516'):
                # We ignore this on domain controllers for now
                continue
            obj = {
                "ObjectIdentifier": "{0}-{1}".format(self.objectsid, rid),
                "Name": "{0}@{1}".format(self.groupmapping.get(rid, 'UNKNOWN'), self.hostname.upper()),
                'Results': results,
                "LocalNames": [], # not sure what this does
                "Collected": True,
                "FailureReason": None # not in use at the moment in bhpy
            }
            data['LocalGroups'].append(obj)

        # Run ACL collection if this was not already done centrally
        if 'acl' in collect and not skip_acl:
            _, aces = parse_binary_acl(data,
                                       'computer',
                                       ADUtils.get_entry_property(entry,
                                                                  'nTSecurityDescriptor',
                                                                  raw=True),
                                       self.addc.objecttype_guid_map,
                                       self.ad.adminsdholder_hash)
            # Parse aces
            data['Aces'] = self.aceresolver.resolve_aces(aces)
            data['Properties'].update(get_owner_rights_properties(data['Aces']))

        return data

    def try_connect(self):
        addr = None
        try:
            addr = self.ad.dnscache.get(self.hostname)
        except KeyError:
            try:
                q = self.ad.dnsresolver.query(self.hostname, 'A', tcp=self.ad.dns_tcp)
                for r in q:
                    addr = r.address

                if addr == None:
                    return False
            # Do exit properly on keyboardinterrupts
            except KeyboardInterrupt:
                raise
            except Exception as e:
                # Doesn't exist
                if "None of DNS query names exist" in str(e):
                    logging.info('Skipping enumeration for %s since it could not be resolved.', self.hostname)
                else:
                    logging.warning('Could not resolve: %s: %s', self.hostname, e)
                return False

            logging.debug('Resolved: %s' % addr)

            self.ad.dnscache.put(self.hostname, addr)

        self.addr = addr

        logging.debug('Trying connecting to computer: %s', self.hostname)
        # We ping the host here, this adds a small overhead for setting up an extra socket
        # but saves us from constructing RPC Objects for non-existing hosts. Also RPC over
        # SMB does not support setting a connection timeout, so we catch this here.
        return ADUtils.tcp_ping(addr, 445)


    def get_dc_registry_data(self):
        """
        Read the registry values on a DC that are relevant for certificate authentication and Netlogon
        """
        with RegistrySession(self) as registry:
            return {
                'CertificateMappingMethods': registry.read_value(r'SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel',
                                                                 'CertificateMappingMethods', -1),
                'StrongCertificateBindingEnforcement': registry.read_value(r'SYSTEM\CurrentControlSet\Services\Kdc',
                                                                           'StrongCertificateBindingEnforcement', -1),
                'VulnerableNetlogonSecurityDescriptor': registry.read_value(r'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters',
                                                                            'VulnerableChannelAllowList'),
            }

    def get_ntlm_registry_data(self):
        """
        Read the registry values that configure NTLM and SMB signing
        """
        values = {
            'RestrictSendingNtlmTraffic': (r'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0', 'RestrictSendingNTLMTraffic'),
            'RestrictReceivingNtlmTraffic': (r'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0', 'RestrictReceivingNTLMTraffic'),
            'NtlmMinServerSec': (r'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0', 'NtlmMinServerSec'),
            'NtlmMinClientSec': (r'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0', 'NtlmMinClientSec'),
            'LmCompatibilityLevel': (r'SYSTEM\CurrentControlSet\Control\Lsa', 'LMCompatibilityLevel'),
            'UseMachineId': (r'SYSTEM\CurrentControlSet\Control\Lsa', 'UseMachineId'),
            'RequireSecuritySignature': (r'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'RequireSecuritySignature'),
            'EnableSecuritySignature': (r'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'EnableSecuritySignature'),
            'ClientAllowedNTLMServers': (r'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0', 'ClientAllowedNTLMServers'),
        }
        data = {'Result': {}, 'Collected': True, 'FailureReason': None}
        with RegistrySession(self) as registry:
            for name, (subkey, value_name) in values.items():
                result = registry.read_value(subkey, value_name)
                data['Result'][name] = result['Value']
                if not result['Collected']:
                    data['Collected'] = False
                    data['FailureReason'] = result['FailureReason']
        # This is a REG_MULTI_SZ value, which is a list of strings
        if data['Result']['ClientAllowedNTLMServers'] is not None:
            data['Result']['ClientAllowedNTLMServers'] = data['Result']['ClientAllowedNTLMServers'].split('\x00')
        return data

    def smb_connect(self):
        """
        Make sure there is an SMB connection, which is set up when connecting to an RPC pipe
        """
        if self.smbconnection is None:
            dce = self.dce_rpc_connect(r'ncacn_np:%s[\PIPE\srvsvc]' % self.addr, srvs.MSRPC_UUID_SRVS)
            if dce is not None:
                dce.disconnect()
        return self.smbconnection

    def get_smb_info(self):
        """
        Check if the SMB server requires signing
        """
        if self.smb_connect() is None:
            return {'Result': None, 'Collected': False, 'FailureReason': 'Could not connect to SMB'}
        smbserver = self.smbconnection.getSMBServer()
        if isinstance(smbserver, SMB3):
            # isSigningRequired() is always true for SMB 3.1.1, so check what the server requested
            required = smbserver._Connection['ServerSecurityMode'] & SMB2_NEGOTIATE_SIGNING_REQUIRED == SMB2_NEGOTIATE_SIGNING_REQUIRED
        else:
            required = self.smbconnection.isSigningRequired()
        return {'Result': {'SigningEnabled': required}, 'Collected': True, 'FailureReason': None}

    def get_webclient_running(self):
        """
        Check if the WebClient service is running, by checking if its named pipe exists
        """
        if self.smb_connect() is None:
            return {'Result': None, 'Collected': False, 'FailureReason': 'Could not connect to SMB'}
        tid = self.smbconnection.connectTree('IPC$')
        try:
            fid = self.smbconnection.openFile(tid, 'DAV RPC SERVICE')
            self.smbconnection.closeFile(tid, fid)
            running = True
        except SessionError as e:
            if e.getErrorCode() == STATUS_OBJECT_NAME_NOT_FOUND:
                running = False
            elif e.getErrorCode() == STATUS_ACCESS_DENIED:
                # The pipe exists, but we are not allowed to open it
                running = True
            else:
                return {'Result': None, 'Collected': False, 'FailureReason': str(e)}
        finally:
            self.smbconnection.disconnectTree(tid)
        return {'Result': running, 'Collected': True, 'FailureReason': None}

    def get_local_principal(self, sid, is_dc):
        """
        Convert the SID of a member of a local group or user right to a BloodHound principal,
        in the same way as SharpHound. Returns None for SIDs that are ignored.
        Accounts that are local to the computer should be resolved with add_local_account.
        """
        if sid in FILTERED_LOCAL_SIDS or sid.startswith(FILTERED_LOCAL_SID_PREFIXES):
            return None
        # Except for Everyone and Authenticated Users, well-known principals refer to the
        # computer itself. On DCs these are the domain principals.
        if not is_dc and sid in ADUtils.WELLKNOWN_SIDS and sid not in ('S-1-1-0', 'S-1-5-11'):
            return {
                'ObjectIdentifier': '%s-%s' % (self.objectsid, sid.split('-')[-1]),
                'ObjectType': 'ADLocal' + ADUtils.WELLKNOWN_SIDS[sid][1].capitalize()
            }
        return self.aceresolver.resolve_sid(sid)

    def add_local_account(self, results, local_names, rid, name, sid_type):
        """
        Add an account of the computer itself to the results. Like SharpHound,
        local users are skipped.
        """
        if sid_type == lsat.SID_NAME_USE.SidTypeUser:
            return
        objectid = '%s-%d' % (self.objectsid, rid)
        results.append({'ObjectIdentifier': objectid, 'ObjectType': 'ADLocalGroup'})
        local_names.append({'ObjectId': objectid, 'PrincipalName': name})

    def rpc_get_user_rights(self, is_dc):
        """
        Get the principals that are allowed to log on with RDP (SeRemoteInteractiveLogonRight)
        """
        result = {
            'Privilege': 'SeRemoteInteractiveLogonRight',
            'Results': [],
            'LocalNames': [],
            'Collected': False,
            'FailureReason': None
        }
        dce = self.dce_rpc_connect(r'ncacn_np:%s[\PIPE\lsarpc]' % self.addr, lsat.MSRPC_UUID_LSAT)
        if dce is None:
            result['FailureReason'] = 'Could not connect to the LSA service'
            return [result]
        try:
            policy = lsad.hLsarOpenPolicy2(dce, lsad.POLICY_VIEW_LOCAL_INFORMATION | lsad.POLICY_LOOKUP_NAMES | MAXIMUM_ALLOWED)['PolicyHandle']
            try:
                resp = lsad.hLsarEnumerateAccountsWithUserRight(dce, policy, result['Privilege'])
                sids = [account['Sid'].formatCanonical() for account in resp['EnumerationBuffer']['Information']]
            except lsad.DCERPCSessionError as e:
                if e.get_error_code() != STATUS_NO_MORE_ENTRIES:
                    raise
                sids = []
            # The accounts of the computer itself, DCs do not have these
            machine_sid = None
            if not is_dc:
                resp = lsad.hLsarQueryInformationPolicy2(dce, policy, lsad.POLICY_INFORMATION_CLASS.PolicyLocalAccountDomainInformation)
                machine_sid = resp['PolicyInformation']['PolicyLocalAccountDomainInfo']['DomainSid'].formatCanonical()
            local_sids = []
            for sid in sids:
                if machine_sid and sid.startswith(machine_sid + '-'):
                    local_sids.append(sid)
                    continue
                principal = self.get_local_principal(sid, is_dc)
                if principal:
                    result['Results'].append(principal)
            if local_sids:
                try:
                    resp = lsat.hLsarLookupSids(dce, policy, local_sids, lsat.LSAP_LOOKUP_LEVEL.LsapLookupWksta)
                except lsat.DCERPCSessionError as e:
                    if e.get_error_code() != STATUS_SOME_NOT_MAPPED:
                        raise
                    resp = e.get_packet()
                for sid, name in zip(local_sids, resp['TranslatedNames']['Names']):
                    self.add_local_account(result['Results'], result['LocalNames'], int(sid.split('-')[-1]), name['Name'], name['Use'])
            result['Collected'] = True
        except DCERPCException as e:
            logging.debug('Could not collect user rights on %s: %s', self.hostname, e)
            result['FailureReason'] = str(e)
        finally:
            dce.disconnect()
        return [result]

    def get_ldap_services(self):
        """
        Check which LDAP services are available on a DC, and whether LDAP signing and
        LDAPS channel binding (EPA) are required
        """
        services = {
            'ldapavailable': ADUtils.tcp_ping(self.addr, 389),
            'ldapsavailable': ADUtils.tcp_ping(self.addr, 636),
        }
        if self.ad.auth.auth_method == 'kerberos':
            # These checks need NTLM authentication
            return services
        if services['ldapavailable']:
            # A bind without signing is refused if signing is required
            result, message = self.ldap_ntlm_bind(389, False, b'')
            if result == 0:
                services['ldapsigning'] = False
            elif result == 8:
                # strongerAuthRequired
                services['ldapsigning'] = True
            else:
                logging.debug('Could not determine LDAP signing on %s: %s', self.hostname, message)
        if services['ldapsavailable']:
            # A bind with invalid channel binding information is refused if channel binding is required
            result, message = self.ldap_ntlm_bind(636, True, b'\x00' * 16)
            if result == 0:
                services['ldapsepa'] = False
            elif message.startswith('80090346'):
                # SEC_E_BAD_BINDINGS
                services['ldapsepa'] = True
            else:
                logging.debug('Could not determine LDAPS channel binding on %s: %s', self.hostname, message)
        return services

    def ldap_ntlm_bind(self, port, use_ssl, channel_binding):
        """
        Perform an NTLM bind without signing and with the given channel binding value.
        Returns the LDAP result code and diagnostic message.
        """
        auth = self.ad.auth
        server = Server(self.addr, port=port, use_ssl=use_ssl, get_info=NONE, connect_timeout=5,
                        tls=Tls(validate=ssl.CERT_NONE))
        connection = Connection(server, receive_timeout=5)
        try:
            connection.open(read_server_info=False)
            type1 = getNTLMSSPType1('', auth.userdomain, signingRequired=False)
            result = self.ldap_sicily_bind(connection, 'sicilyNegotiate', SicilyNegotiate(type1.getData()))
            if result['result'] != 0:
                return result['result'], result['message']
            lm_hash = unhexlify(auth.lm_hash) if auth.lm_hash else ''
            nt_hash = unhexlify(auth.nt_hash) if auth.nt_hash else ''
            type3, _ = getNTLMSSPType3(type1, result['server_creds'], auth.username, auth.password, auth.userdomain,
                                       lm_hash, nt_hash, channel_binding_value=channel_binding, service='ldap')
            result = self.ldap_sicily_bind(connection, 'sicilyResponse', SicilyResponse(type3.getData()))
            return result['result'], result['message']
        except Exception as e:
            return None, str(e)
        finally:
            connection.unbind()

    @staticmethod
    def ldap_sicily_bind(connection, kind, value):
        request = BindRequest()
        request['version'] = Version(connection.version)
        request['name'] = 'NTLM' if kind == 'sicilyNegotiate' else ''
        request['authentication'] = AuthenticationChoice().setComponentByName(kind, value)
        return connection.post_send_single_response(connection.send('bindRequest', request))[0]

    def dce_rpc_connect(self, binding, uuid, integrity=False):
        if self.permanentfailure:
            logging.debug('Skipping connection because of previous failure')
            return None
        logging.debug('DCE/RPC binding: %s', binding)

        try:
            self.rpc = transport.DCERPCTransportFactory(binding)
            self.rpc.set_connect_timeout(1.0)

            # Set name/host explicitly
            self.rpc.setRemoteName(self.hostname)
            self.rpc.setRemoteHost(self.addr)

            # Use Kerberos if we have a TGT
            if hasattr(self.rpc, 'set_kerberos') and self.ad.auth.tgt and self.auth_method in ('auto', 'kerberos'):
                self.rpc.set_kerberos(True, self.ad.auth.kdc)
                if not self.TGS:
                    try:
                        self.TGS = self.ad.auth.get_tgs_for_smb(self.hostname)
                    except Exception as exc:
                        logging.debug(traceback.format_exc())
                        if self.auth_method == 'auto':
                            logging.warning('Failed to get service ticket for %s, falling back to NTLM auth', self.hostname)
                            self.auth_method = 'ntlm'
                        else:
                            logging.warning('Failed to get service ticket for %s, skipping host', self.hostname)
                            self.permanentfailure = True
                            return None
                if hasattr(self.rpc, 'set_credentials'):
                    if self.auth_method == 'auto':
                        # Set all we have
                        self.rpc.set_credentials(self.ad.auth.username, self.ad.auth.password,
                                                 domain=self.ad.auth.userdomain,
                                                 lmhash=self.ad.auth.lm_hash,
                                                 nthash=self.ad.auth.nt_hash,
                                                 aesKey=self.ad.auth.aeskey,
                                                 TGS=self.TGS)
                    elif self.auth_method == 'kerberos':
                        # Kerberos only
                        self.rpc.set_credentials(self.ad.auth.username, '',
                                                 domain=self.ad.auth.userdomain,
                                                 TGS=self.TGS)
                    else:
                        # NTLM fallback triggered
                        self.rpc.set_credentials(self.ad.auth.username, self.ad.auth.password,
                                                 domain=self.ad.auth.userdomain,
                                                 lmhash=self.ad.auth.lm_hash,
                                                 nthash=self.ad.auth.nt_hash)
            # Else set the required stuff for NTLM
            elif hasattr(self.rpc, 'set_credentials'):
                self.rpc.set_credentials(self.ad.auth.username, self.ad.auth.password,
                                         domain=self.ad.auth.userdomain,
                                         lmhash=self.ad.auth.lm_hash,
                                         nthash=self.ad.auth.nt_hash)

            # Use strict validation if possible
            if hasattr(self.rpc, 'set_hostname_validation'):
                self.rpc.set_hostname_validation(True, False, self.hostname)

            # Uncomment to force SMB2 (especially for development to prevent encryption)
            # will break clients only supporting SMB1 ofc
            # self.rpc.preferred_dialect(smb3structs.SMB2_DIALECT_21)

            # Re-use the SMB connection if possible
            if self.smbconnection:
                self.rpc.set_smb_connection(self.smbconnection)
            dce = self.rpc.get_dce_rpc()

            # Some interfaces require integrity (such as scheduled tasks)
            # others don't support it at all and error out.
            if integrity:
                dce.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_INTEGRITY)

            # Try connecting, catch hostname validation
            try:
                dce.connect()
            except HostnameValidationExceptions as exc:
                logging.info('Ignoring host %s since its hostname does not match: %s', self.hostname, str(exc))
                self.permanentfailure = True
                return None
            except SessionError as exc:
                if ('STATUS_PIPE_NOT_AVAILABLE' in str(exc) or 'STATUS_OBJECT_NAME_NOT_FOUND' in str(exc)) and 'winreg' in binding.lower():
                    # This can happen, silently ignore
                    return None
                if 'STATUS_MORE_PROCESSING_REQUIRED' in str(exc):
                    if self.auth_method == 'kerberos':
                        logging.warning('Kerberos auth failed and no more auth methods to try.')
                    elif self.auth_method == 'auto':
                        logging.debug('Kerberos auth failed. Falling back to NTLM')
                        self.auth_method = 'ntlm'
                        # Close connection and retry
                        try:
                            self.rpc.get_smb_connection().close()
                        except:
                            pass
                        # Try again!
                        return self.dce_rpc_connect(binding, uuid, integrity)
                # Else, just log it
                logging.debug(traceback.format_exc())
                logging.warning('DCE/RPC connection failed: %s', str(exc))
                return None

            if self.smbconnection is None:
                self.smbconnection = self.rpc.get_smb_connection()
                # We explicity set the smbconnection back to the rpc object
                # this way it won't be closed when we call disconnect()
                self.rpc.set_smb_connection(self.smbconnection)

            # Hostname validation
            authname = self.smbconnection.getServerName()
            if authname and authname.lower() != self.hostname.split('.')[0].lower():
                logging.info('Ignoring host %s since its reported name %s does not match', self.hostname, authname)
                self.permanentfailure = True
                return None

            dce.bind(uuid)
        except DCERPCException as e:
            logging.debug(traceback.format_exc())
            logging.warning('DCE/RPC connection failed: %s', str(e))
            return None
        except KeyboardInterrupt:
            raise
        except Exception as e:
            logging.debug(traceback.format_exc())
            logging.warning('DCE/RPC connection failed: %s', e)
            return None
        except:
            logging.warning('DCE/RPC connection failed (unknown error)')
            return None

        return dce

    def rpc_get_loggedon(self):
        """
        Query logged on users via RPC.
        Requires admin privs
        """
        binding = r'ncacn_np:%s[\PIPE\wkssvc]' % self.addr
        loggedonusers = set()
        dce = self.dce_rpc_connect(binding, wkst.MSRPC_UUID_WKST)
        if dce is None:
            logging.warning('Connection failed: %s', binding)
            return
        try:
            # 1 means more detail, including the domain
            resp = wkst.hNetrWkstaUserEnum(dce, 1)
            for record in resp['UserInfo']['WkstaUserInfo']['Level1']['Buffer']:
                # Skip computer accounts
                if record['wkui1_username'][-2] == '$':
                    continue
                # Skip sessions for local accounts
                if record['wkui1_logon_domain'][:-1].upper() == self.samname[:-1].upper():
                    continue
                domain = record['wkui1_logon_domain'][:-1].upper()
                domain_entry = self.ad.get_domain_by_name(domain)
                if domain_entry is not None:
                    domain = ADUtils.ldap2domain(domain_entry['attributes']['distinguishedName'])
                logging.debug('Found logged on user at %s: %s@%s' % (self.hostname, record['wkui1_username'][:-1], domain))
                loggedonusers.add((record['wkui1_username'][:-1], domain))
        except DCERPCException as e:
            if 'rpc_s_access_denied' in str(e):
                logging.debug('Access denied while enumerating LoggedOn on %s, probably no admin privs', self.hostname)
            else:
                logging.debug('Exception connecting to RPC: %s', e)
        except Exception as e:
            if 'connection reset' in str(e):
                logging.debug('Connection was reset: %s', e)
            else:
                raise e

        dce.disconnect()
        return list(loggedonusers)

    def rpc_close(self):
        if self.smbconnection:
            self.smbconnection.logoff()

    def rpc_get_sessions(self):
        binding = r'ncacn_np:%s[\PIPE\srvsvc]' % self.addr

        dce = self.dce_rpc_connect(binding, srvs.MSRPC_UUID_SRVS)

        if dce is None:
            return

        try:
            resp = srvs.hNetrSessionEnum(dce, '\x00', NULL, 10)
        except DCERPCException as e:
            if 'rpc_s_access_denied' in str(e):
                logging.debug('Access denied while enumerating Sessions on %s, likely a patched OS', self.hostname)
                return []
            else:
                raise
        except Exception as e:
            if str(e).find('Broken pipe') >= 0:
                return
            else:
                raise

        sessions = []

        for session in resp['InfoStruct']['SessionInfo']['Level10']['Buffer']:
            userName = session['sesi10_username'][:-1]
            ip = session['sesi10_cname'][:-1]
            # Strip \\ from IPs
            if ip[:2] == '\\\\':
                ip = ip[2:]
            # Skip empty IPs
            if ip == '':
                continue
            # Skip our connection
            if userName == self.ad.auth.username:
                continue
            # Skip empty usernames
            if len(userName) == 0:
                continue
            # Skip machine accounts
            if userName[-1] == '$':
                continue
            # Skip local connections
            if ip in ['127.0.0.1', '[::1]']:
                continue
            # IPv6 address
            if ip[0] == '[' and ip[-1] == ']':
                ip = ip[1:-1]

            logging.info('User %s is logged in on %s from %s' % (userName, self.hostname, ip))

            sessions.append({'user': userName, 'source': ip, 'target': self.hostname})

        dce.disconnect()

        return sessions

    def rpc_get_registry_sessions(self):
        binding = r'ncacn_np:%s[\pipe\winreg]' % self.addr

        # Try to bind to the Remote Registry RPC interface, if it fails try again once.
        binding_attempts = 2
        while binding_attempts > 0:
            dce = self.dce_rpc_connect(binding, rrp.MSRPC_UUID_RRP)
            if dce is None:
                # If the Remote Registry is not yet started, the named pipe '\pipe\winreg' does not
                # exist and therefore the following exception is expected: STATUS_PIPE_NOT_AVAILABLE.
                # But this initial attempt should trigger it. Wait 1s and hope the service had enough
                # time to start.
                time.sleep(1)
            else:
                # We could connect to the Remote Registry, so exit the loop.
                break
            binding_attempts -= 1

        # If the two binding attempts failed, silently return.
        if dce is None:
            logging.debug('Failed opening remote registry after 2 attempts')
            return

        registry_sessions = []

        # Impacket's 'hOpenUsers' will allow us to open the remote HKU hive.
        try:
            resp = rrp.hOpenUsers(dce)
        except DCERPCException as e:
            if 'rpc_s_access_denied' in str(e):
                logging.debug('Access denied while enumerating Registry Sessions on %s', self.hostname)
                return []
            else:
                logging.debug('Exception connecting to RPC: %s', e)
        except Exception as e:
            if str(e).find('Broken pipe') >= 0:
                return
            else:
                raise

        # Once we have a handle on the remote HKU hive, we can call 'BaseRegEnumKey' in a loop in
        # order to enumerate the subkeys which names are the SIDs of the logged in users.
        key_handle = resp['phKey']
        index = 1
        sid_filter = "^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$"
        while True:
            try:
                resp = rrp.hBaseRegEnumKey(dce, key_handle, index)
                sid = resp['lpNameOut'].rstrip('\0')
                if re.match(sid_filter, sid):
                    logging.info('User with SID %s is logged in on %s' % (sid, self.hostname))
                    # Ignore local accounts (best effort, self.sid is only
                    # populated if we enumerated a group before)
                    if self.sid and sid.startswith(self.sid):
                        index += 1
                        continue
                    registry_sessions.append({'user': sid})
                index += 1
            except:
                break

        rrp.hBaseRegCloseKey(dce, key_handle)
        dce.disconnect()

        return registry_sessions

    """
    """
    def rpc_get_domain_trusts(self):
        binding = r'ncacn_np:%s[\PIPE\netlogon]' % self.addr

        dce = self.dce_rpc_connect(binding, nrpc.MSRPC_UUID_NRPC)

        if dce is None:
            return

        try:
            req = nrpc.DsrEnumerateDomainTrusts()
            req['ServerName'] = NULL
            req['Flags'] = 1
            resp = dce.request(req)
        except Exception as e:
            raise e

        for domain in resp['Domains']['Domains']:
            logging.info('Found domain trust from %s to %s', self.hostname, domain['NetbiosDomainName'])
            self.trusts.append({'domain': domain['DnsDomainName'],
                                'type': domain['TrustType'],
                                'flags': domain['Flags']})

        dce.disconnect()


    def rpc_get_services(self):
        """
        Query services with stored credentials via RPC.
        These credentials can be dumped with mimikatz via lsadump::secrets or via secretsdump.py
        """
        binding = r'ncacn_np:%s[\PIPE\svcctl]' % self.addr
        serviceusers = []
        dce = self.dce_rpc_connect(binding, scmr.MSRPC_UUID_SCMR)
        if dce is None:
            return serviceusers
        try:
            resp = scmr.hROpenSCManagerW(dce)
            scManagerHandle = resp['lpScHandle']
            # TODO: Figure out if filtering out service types makes sense
            resp = scmr.hREnumServicesStatusW(dce,
                                              scManagerHandle,
                                              dwServiceType=scmr.SERVICE_WIN32_OWN_PROCESS,
                                              dwServiceState=scmr.SERVICE_STATE_ALL)
            # TODO: Skip well-known services to save on traffic
            for i in range(len(resp)):
                try:
                    ans = scmr.hROpenServiceW(dce, scManagerHandle, resp[i]['lpServiceName'][:-1])
                    serviceHandle = ans['lpServiceHandle']
                    svcresp = scmr.hRQueryServiceConfigW(dce, serviceHandle)
                    svc_user = svcresp['lpServiceConfig']['lpServiceStartName'][:-1]
                    if '@' in svc_user:
                        logging.info("Found user service: %s running as %s on %s",
                                     resp[i]['lpServiceName'][:-1],
                                     svc_user,
                                     self.hostname)
                        serviceusers.append(svc_user)
                except DCERPCException as e:
                    if 'rpc_s_access_denied' not in str(e):
                        logging.debug('Exception querying service %s via RPC: %s', resp[i]['lpServiceName'][:-1], e)
        except DCERPCException as e:
            logging.debug('Exception connecting to RPC: %s', e)
        except Exception as e:
            if 'connection reset' in str(e):
                logging.debug('Connection was reset: %s', e)
            else:
                raise e

        dce.disconnect()
        return serviceusers


    def rpc_get_schtasks(self):
        """
        Query the scheduled tasks via RPC. Requires admin privileges.
        These credentials can be dumped with mimikatz via vault::cred
        """
        # Blacklisted folders (Default ones)
        blacklist = [u'Microsoft\x00']
        # Start with the root folder
        folders = ['\\']
        tasks = []
        schtaskusers = []
        binding = r'ncacn_np:%s[\PIPE\atsvc]' % self.addr
        try:
            dce = self.dce_rpc_connect(binding, tsch.MSRPC_UUID_TSCHS, True)
            if dce is None:
                return schtaskusers
            # Get root folder
            resp = tsch.hSchRpcEnumFolders(dce, '\\')
            for item in resp['pNames']:
                data = item['Data']
                if data not in blacklist:
                    folders.append('\\'+data)

            # Enumerate the folders we found
            # subfolders not supported yet
            for folder in folders:
                try:
                    resp = tsch.hSchRpcEnumTasks(dce, folder)
                    for item in resp['pNames']:
                        data = item['Data']
                        if folder != '\\':
                            # Make sure to strip the null byte
                            tasks.append(folder[:-1]+'\\'+data)
                        else:
                            tasks.append(folder+data)
                except DCERPCException as e:
                    logging.debug('Error enumerating task folder %s: %s', folder, e)
            for task in tasks:
                try:
                    resp = tsch.hSchRpcRetrieveTask(dce, task)
                    # This returns a tuple (sid, logontype) or None
                    userinfo = ADUtils.parse_task_xml(resp['pXml'])
                    if userinfo:
                        if userinfo[1] == u'Password':
                            # Convert to byte string because our cache format is in bytes
                            schtaskusers.append(str(userinfo[0]))
                            logging.info('Found scheduled task %s on %s with stored credentials for SID %s',
                                         task,
                                         self.hostname,
                                         userinfo[0])
                except DCERPCException as e:
                    logging.debug('Error querying task %s: %s', task, e)
        except DCERPCException as e:
            logging.debug('Exception enumerating scheduled tasks: %s', e)

        dce.disconnect()
        return schtaskusers


    """
    This magic is mostly borrowed from impacket/examples/netview.py
    """
    def rpc_get_group_members(self, group_rid, resultlist):
        binding = r'ncacn_np:%s[\PIPE\samr]' % self.addr
        unresolved = []
        dce = self.dce_rpc_connect(binding, samr.MSRPC_UUID_SAMR)

        if dce is None:
            return

        try:
            resp = samr.hSamrConnect(dce)
            serverHandle = resp['ServerHandle']
            # Attempt to get the SID from this computer to filter local accounts later
            if not self.sid:
                try:
                    resp = samr.hSamrLookupDomainInSamServer(dce, serverHandle, self.samname[:-1])
                    self.sid = resp['DomainId'].formatCanonical()
                # This doesn't always work (for example on DCs)
                except DCERPCException as e:
                    # Make it a string which is guaranteed not to match a SID
                    self.sid = 'UNKNOWN'


            # Enumerate the domains known to this computer
            resp = samr.hSamrEnumerateDomainsInSamServer(dce, serverHandle)
            domains = resp['Buffer']['Buffer']

            # Query the builtin domain (derived from this SID)
            sid = RPC_SID()
            sid.fromCanonical('S-1-5-32')

            logging.debug('Opening domain handle')
            # Open a handle to this domain
            resp = samr.hSamrOpenDomain(dce,
                                        serverHandle=serverHandle,
                                        desiredAccess=samr.DOMAIN_LOOKUP | MAXIMUM_ALLOWED,
                                        domainId=sid)
            domainHandle = resp['DomainHandle']
            try:
                resp = samr.hSamrOpenAlias(dce,
                                           domainHandle,
                                           desiredAccess=samr.ALIAS_LIST_MEMBERS | MAXIMUM_ALLOWED,
                                           aliasId=group_rid)
            except samr.DCERPCSessionError as error:
                # Group does not exist
                if 'STATUS_NO_SUCH_ALIAS' in str(error):
                    logging.debug('No group with RID %d exists', group_rid)
                    return

            aliashandle = resp['AliasHandle']
            resp = samr.hSamrQueryInformationAlias(dce, aliasHandle=aliashandle)

            info = resp['Buffer']['General']
            self.groupmapping[group_rid] = info['Name'].upper()

            if info['MemberCount'] > 0:
                # Only query if we have members
                resp = samr.hSamrGetMembersInAlias(dce,
                                                   aliasHandle=aliashandle)
                for member in resp['Members']['Sids']:
                    sid_string = member['SidPointer'].formatCanonical()

                    logging.debug('Found %d SID: %s', group_rid, sid_string)
                    if not sid_string.startswith(self.sid):
                        # If the sid is known, we can add the admin value directly
                        try:
                            siddata = self.ad.sidcache.get(sid_string)
                            if siddata is None:
                                unresolved.append(sid_string)
                            else:
                                logging.debug('Sid is cached: %s', siddata['principal'])
                                resultlist.append({'ObjectIdentifier': sid_string,
                                                   'ObjectType': siddata['type'].capitalize()})
                        except KeyError:
                            # Append it to the list of unresolved SIDs
                            unresolved.append(sid_string)
                    else:
                        logging.debug('Ignoring local group %s', sid_string)
        except DCERPCException as e:
            if 'rpc_s_access_denied' in str(e):
                logging.debug('Access denied while enumerating groups on %s, likely a patched OS', self.hostname)
            else:
                raise
        except Exception as e:
            if 'connection reset' in str(e):
                logging.debug('Connection was reset: %s', e)
            else:
                raise e

        dce.disconnect()
        return unresolved


    def rpc_resolve_sids(self, sids, resultlist):
        """
        Resolve any remaining unknown SIDs for local accounts.
        """
        # If all sids were already cached, we can just return
        if sids is None or len(sids) == 0:
            return
        binding = r'ncacn_np:%s[\PIPE\lsarpc]' % self.addr

        dce = self.dce_rpc_connect(binding, lsat.MSRPC_UUID_LSAT)

        if dce is None:
            return

        try:
            resp = lsad.hLsarOpenPolicy2(dce, lsat.POLICY_LOOKUP_NAMES | MAXIMUM_ALLOWED)
        except Exception as e:
            if str(e).find('Broken pipe') >= 0:
                return
            else:
                raise

        policyHandle = resp['PolicyHandle']

        # We could look up the SIDs all at once, but if not all SIDs are mapped, we don't know which
        # ones were resolved and which not, making it impossible to map them in the cache.
        # Therefor we use more SAMR calls at the start, but after a while most SIDs will be reliable
        # in our cache and this function doesn't even need to get called anymore.
        for sid_string in sids:
            try:
                resp = lsat.hLsarLookupSids(dce, policyHandle, [sid_string], lsat.LSAP_LOOKUP_LEVEL.enumItems.LsapLookupWksta)
            except DCERPCException as e:
                if str(e).find('STATUS_NONE_MAPPED') >= 0:
                    logging.warning('SID %s lookup failed, return status: STATUS_NONE_MAPPED', sid_string)
                    # Try next SID
                    continue
                elif str(e).find('STATUS_SOME_NOT_MAPPED') >= 0:
                    # Not all could be resolved, work with the ones that could
                    resp = e.get_packet()
                else:
                    raise
            except NetBIOSTimeout as e:
                logging.warning('Connection timed out while resolving sids')
                continue

            domains = []
            for entry in resp['ReferencedDomains']['Domains']:
                domains.append(entry['Name'])

            for entry in resp['TranslatedNames']['Names']:
                domain = domains[entry['DomainIndex']]
                domain_entry = self.ad.get_domain_by_name(domain)
                if domain_entry is not None:
                    domain = ADUtils.ldap2domain(domain_entry['attributes']['distinguishedName'])
                # TODO: what if it isn't? Should we fall back to LDAP?

                if entry['Name'] != '':
                    resolved_entry = ADUtils.resolve_sid_entry(entry, domain)
                    logging.debug('Resolved SID to name: %s', resolved_entry['principal'])
                    resultlist.append({'ObjectIdentifier': sid_string,
                                       'ObjectType': resolved_entry['type'].capitalize()})
                    # Add it to our cache
                    self.ad.sidcache.put(sid_string, resolved_entry)
                else:
                    logging.warning('Resolved name is empty [%s]', entry)
        try:
            dce.disconnect()
        except NetBIOSError:
            pass
