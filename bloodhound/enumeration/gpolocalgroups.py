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
import re
import xml.etree.ElementTree as ET
from io import BytesIO
from impacket.dcerpc.v5 import srvs
from bloodhound.ad.utils import ADUtils, AceResolver
from bloodhound.ad.computer import ADComputer

"""
Resolve the local group memberships that are configured with Group Policy, in the
same way as SharpHound. Both Group Policy Preferences (Groups.xml) and Restricted
Groups (GptTmpl.inf) are read from SYSVOL.
"""

# The local groups that are collected, by RID
LOCAL_GROUPS = {
    544: 'LocalAdmins',
    555: 'RemoteDesktopUsers',
    562: 'DcomUsers',
    580: 'PSRemoteUsers',
}

LOCAL_GROUP_NAMES = {
    'administrators': 544,
    'remote desktop users': 555,
    'distributed com users': 562,
    'remote management users': 580,
}

GROUP_SID_RE = re.compile(r'S-1-5-32-(544|555|562|580)$', re.IGNORECASE)
MEMBERS_RE = re.compile(r'^\*?S-1-5-32-(544|555|562|580)__Members$', re.IGNORECASE)
MEMBEROF_RE = re.compile(r'^\*?(.+)__Memberof$', re.IGNORECASE)

def decode_file(data):
    """
    GptTmpl.inf files are UTF-16 encoded, Groups.xml files UTF-8
    """
    if data.startswith(b'\xff\xfe') or data.startswith(b'\xfe\xff'):
        return data.decode('utf-16')
    return data.decode('utf-8-sig', 'ignore')

def parse_groups_xml(content, resolve):
    """
    Parse a Group Policy Preferences Groups.xml file. Returns a list of
    (action, rid, principal) tuples, where action is add, delete, delete_users
    or delete_groups
    """
    actions = []
    try:
        root = ET.fromstring(content)
    except ET.ParseError:
        logging.warning('Could not parse Groups.xml')
        return actions
    if root.get('disabled') == '1':
        return actions
    for properties in root.iter('Properties'):
        # Only updates of existing groups are applied
        if properties.get('action', '').upper() != 'U':
            continue
        match = GROUP_SID_RE.match(properties.get('groupSid', '').strip())
        if match:
            rid = int(match.group(1))
        else:
            rid = LOCAL_GROUP_NAMES.get(properties.get('groupName', '').strip().lower())
        if rid is None:
            continue
        if properties.get('deleteAllUsers') == '1':
            actions.append(('delete_users', rid, None))
        if properties.get('deleteAllGroups') == '1':
            actions.append(('delete_groups', rid, None))
        for member in properties.iter('Member'):
            action = member.get('action', '').upper()
            if action not in ('ADD', 'REMOVE'):
                continue
            # The SID is used if it is set, otherwise the name is resolved
            principal = resolve(member.get('sid') or member.get('name'))
            if principal:
                actions.append(('add' if action == 'ADD' else 'delete', rid, principal))
    return actions

def parse_gpttmpl_inf(content, resolve):
    """
    Parse the [Group Membership] section of a GptTmpl.inf file (Restricted Groups).
    Returns two dicts of rid -> list of principals: the members of the local groups
    (which replace the existing members) and the principals that are added to them.
    """
    members = {}
    memberof = {}
    in_section = False
    for line in content.splitlines():
        line = line.strip()
        if line.startswith('['):
            in_section = line.lower() == '[group membership]'
            continue
        if not in_section or '=' not in line:
            continue
        key, value = [part.strip() for part in line.split('=', 1)]
        if not value:
            continue
        match = MEMBERS_RE.match(key)
        if match:
            rid = int(match.group(1))
            for member in value.split(','):
                principal = resolve(member.strip().lstrip('*'))
                if principal:
                    members.setdefault(rid, []).append(principal)
            continue
        match = MEMBEROF_RE.match(key)
        if match:
            principal = resolve(match.group(1))
            if not principal:
                continue
            for group in value.split(','):
                group_match = GROUP_SID_RE.match(group.strip().lstrip('*'))
                if group_match:
                    memberof.setdefault(int(group_match.group(1)), []).append(principal)
    return members, memberof

class GPOLocalGroupProcessor(object):
    """
    Calculates the GPOChanges of a domain or OU: the computers that are affected by the
    linked GPOs and the principals that are added to their local groups.
    """
    def __init__(self, addomain, addc):
        self.addomain = addomain
        self.addc = addc
        self.aceresolver = AceResolver(addomain, addomain.objectresolver)
        # Parsed GPOs by DN
        self.gpo_cache = {}
        self.dc = None

    def connect(self):
        """
        Connect to SYSVOL on the DC, using the same authentication as for computer enumeration
        """
        self.dc = ADComputer(hostname=self.addc.hostname, ad=self.addomain, addc=self.addc)
        if not self.dc.try_connect() or \
           self.dc.dce_rpc_connect(r'ncacn_np:%s[\PIPE\srvsvc]' % self.dc.addr, srvs.MSRPC_UUID_SRVS) is None:
            logging.warning('Could not connect to SYSVOL on %s, GPO local groups will not be collected', self.addc.hostname)
            self.dc.smbconnection = None

    def close(self):
        if self.dc:
            self.dc.rpc_close()

    def read_sysvol_file(self, path):
        """
        Read a file from SYSVOL, path is a UNC path like \\\\domain\\SysVol\\domain\\Policies\\{GUID}\\...
        """
        if self.dc is None:
            self.connect()
        if not self.dc.smbconnection:
            return None
        share, filepath = path.lstrip('\\').split('\\', 2)[1:]
        data = BytesIO()
        try:
            self.dc.smbconnection.getFile(share, filepath, data.write)
        except Exception as e:
            # Most GPOs do not contain these files
            logging.debug('Could not read %s: %s', path, e)
            return None
        return decode_file(data.getvalue())

    def resolve_principal(self, name):
        """
        Resolve a SID or (DOMAIN\\)account name from a GPO to a BloodHound principal
        """
        if not name:
            return None
        name = name.strip()
        if name.upper().startswith('S-1-'):
            return self.aceresolver.resolve_sid(name.upper())
        domain_dn = None
        if '\\' in name:
            netbios, name = name.split('\\', 1)
            if netbios.upper() in self.addomain.nbdomains:
                domain_dn = ADUtils.get_entry_property(self.addomain.nbdomains[netbios.upper()], 'distinguishedName')
        for samname in (name, name + '$'):
            for entry in self.addomain.objectresolver.resolve_samname(samname) or []:
                if domain_dn and not ADUtils.get_entry_property(entry, 'distinguishedName', '').upper().endswith(domain_dn.upper()):
                    continue
                resolved = ADUtils.resolve_ad_entry(entry)
                return {'ObjectIdentifier': resolved['objectid'], 'ObjectType': resolved['type']}
        logging.debug('Could not resolve GPO local group member %s', name)
        return None

    def parse_gpo(self, gpo_dn):
        """
        Get the local group changes of a GPO, as (groups.xml actions, restricted members, restricted memberof)
        """
        if gpo_dn in self.gpo_cache:
            return self.gpo_cache[gpo_dn]
        result = ([], {}, {})
        entry = self.addc.ldap_get_single(gpo_dn, attributes=['gPCFileSysPath', 'flags'])
        # Flags 2 and 3 mean that the computer configuration of the GPO is disabled
        if entry and ADUtils.get_entry_property(entry, 'flags', 0) not in (2, 3):
            path = ADUtils.get_entry_property(entry, 'gPCFileSysPath')
            groups_xml = self.read_sysvol_file(path + '\\MACHINE\\Preferences\\Groups\\Groups.xml')
            gpttmpl = self.read_sysvol_file(path + '\\MACHINE\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf')
            actions = parse_groups_xml(groups_xml, self.resolve_principal) if groups_xml else []
            members, memberof = parse_gpttmpl_inf(gpttmpl, self.resolve_principal) if gpttmpl else ({}, {})
            result = (actions, members, memberof)
        self.gpo_cache[gpo_dn] = result
        return result

    def get_affected_computers(self, distinguishedname):
        entries = self.addc.search('(&(sAMAccountType=805306369)(!(objectClass=msDS-GroupManagedServiceAccount))(!(objectClass=msDS-ManagedServiceAccount)))',
                                   ['objectSid'],
                                   search_base=distinguishedname)
        return [{'ObjectIdentifier': ADUtils.get_entry_property(entry, 'objectSid'), 'ObjectType': 'Computer'} for entry in entries]

    def get_gpo_changes(self, gplink, distinguishedname):
        """
        Get the GPOChanges for a domain or OU with the given gPLink attribute
        """
        changes = {
            'AffectedComputers': [],
            'DcomUsers': [],
            'LocalAdmins': [],
            'PSRemoteUsers': [],
            'RemoteDesktopUsers': []
        }
        if not gplink:
            return changes
        changes['AffectedComputers'] = self.get_affected_computers(distinguishedname)
        if not changes['AffectedComputers']:
            return changes

        # Enforced GPOs take precedence, so they are applied last
        links = list(ADUtils.parse_gplink_string(gplink))
        gpos = [dn for dn, option in links if option == 0] + [dn for dn, option in links if option == 2]
        localgroups = {rid: [] for rid in LOCAL_GROUPS}
        restricted_members = {}
        restricted_memberof = {}
        for gpo_dn in gpos:
            actions, members, memberof = self.parse_gpo(gpo_dn)
            # Restricted groups of a later GPO replace those of an earlier GPO
            restricted_members.update(members)
            restricted_memberof.update(memberof)
            for action, rid, principal in actions:
                if action == 'add':
                    localgroups[rid].append(principal)
                elif action == 'delete':
                    localgroups[rid] = [member for member in localgroups[rid] if member != principal]
                elif action == 'delete_users':
                    localgroups[rid] = [member for member in localgroups[rid] if member['ObjectType'] != 'User']
                elif action == 'delete_groups':
                    localgroups[rid] = [member for member in localgroups[rid] if member['ObjectType'] != 'Group']

        for rid, field in LOCAL_GROUPS.items():
            # Restricted group members replace the members set with Group Policy Preferences
            members = restricted_memberof.get(rid, []) + restricted_members.get(rid, localgroups[rid])
            for member in members:
                if member not in changes[field]:
                    changes[field].append(member)
        return changes
