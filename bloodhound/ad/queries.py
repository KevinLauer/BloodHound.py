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

"""
LDAP filters and attribute lists used for collection. The filters match the ones
used by SharpHound, so the same set of objects is collected.
"""

USERS_FILTER = '(|(samaccounttype=805306368)(samaccounttype=805306370))'
GROUPS_FILTER = ('(|(samaccounttype=268435456)(samaccounttype=268435457)'
                 '(samaccounttype=536870912)(samaccounttype=536870913))')
GPOS_FILTER = '(&(objectcategory=groupPolicyContainer)(flags=*))'
OUS_FILTER = '(objectCategory=organizationalUnit)'
CONTAINERS_FILTER = '(&(!(objectClass=groupPolicyContainer))(objectClass=container))'
BUILTIN_DOMAINS_FILTER = '(objectClass=builtinDomain)'
# Containers in the configuration partition, including the partition itself,
# the sites container and the PKI OID container
CONFIGURATION_CONTAINERS_FILTER = ('(|(objectClass=configuration)(objectClass=sitesContainer)'
                                   '(&(objectClass=msPKI-Enterprise-Oid)(cn=OID))' + CONTAINERS_FILTER + ')')

# Direct children of a container that are linked as ChildObjects
CONTAINER_CHILD_FILTER = (
    '(|'
    '(samaccounttype=805306369)'
    '(samaccounttype=805306368)(samaccounttype=805306370)'
    '(samaccounttype=268435456)(samaccounttype=268435457)'
    '(samaccounttype=536870912)(samaccounttype=536870913)'
    '(objectcategory=organizationalUnit)'
    '(&(!(objectClass=groupPolicyContainer))(objectClass=container))'
    '(objectClass=builtinDomain)'
    ')'
)

# Attributes requested for all object types when ObjectProps is collected
OBJECT_PROPERTIES = [
    'objectClass', 'objectGUID', 'name', 'whenCreated', 'groupType',
    'sIDHistory', 'canonicalName', 'dNSHostName', 'primaryGroupID',
    'operatingSystem', 'operatingSystemServicePack', 'operatingSystemVersion',
    'servicePrincipalName', 'userAccountControl', 'lastLogon',
    'lastLogonTimestamp', 'pwdLastSet', 'sAMAccountType', 'displayName',
    'description', 'mail', 'title', 'homeDirectory', 'userPassword',
    'unicodePwd', 'scriptPath', 'profilePath', 'adminCount',
    'msDS-AllowedToDelegateTo', 'msDS-SupportedEncryptionTypes', 'gPLink',
    'gPOptions', 'gPCFileSysPath', 'flags', 'msDS-Behavior-Version',
    'ms-DS-MachineAccountQuota', 'msDS-ExpirePasswordsOnSmartCardOnlyAccounts',
    'minPwdLength', 'pwdProperties', 'pwdHistoryLength', 'lockoutThreshold',
    'minPwdAge', 'maxPwdAge', 'lockoutDuration', 'lockOutObservationWindow',
]

USER_BASE_ATTRIBUTES = [
    'sAMAccountName', 'distinguishedName', 'sAMAccountType', 'objectSid',
    'primaryGroupID', 'isDeleted', 'objectClass', 'objectGUID', 'name', 'servicePrincipalName',
]
GROUP_BASE_ATTRIBUTES = [
    'distinguishedName', 'sAMAccountName', 'sAMAccountType', 'objectSid',
    'member', 'canonicalName', 'objectGUID', 'objectClass', 'name', 'isDeleted',
]
COMPUTER_BASE_ATTRIBUTES = [
    'sAMAccountName', 'userAccountControl', 'distinguishedName', 'dNSHostName',
    'sAMAccountType', 'objectSid', 'primaryGroupID', 'isDeleted', 'objectClass',
    'objectGUID', 'name',
]
GPO_BASE_ATTRIBUTES = [
    'distinguishedName', 'name', 'objectGUID', 'gPCFileSysPath', 'displayName',
    'flags', 'gPLink', 'gPOptions', 'objectClass', 'isDeleted',
]
OU_BASE_ATTRIBUTES = [
    'distinguishedName', 'name', 'objectGUID', 'gPLink', 'gPOptions',
    'objectClass', 'isDeleted',
]
CONTAINER_BASE_ATTRIBUTES = [
    'distinguishedName', 'name', 'objectGUID', 'isCriticalSystemObject',
    'objectClass', 'objectCategory', 'gPLink', 'gPOptions',
]
CHILD_ATTRIBUTES = [
    'objectSid', 'objectGUID', 'objectClass', 'distinguishedName',
    'sAMAccountName', 'sAMAccountType', 'name',
]

def merge_attributes(*groups):
    """
    Merge attribute lists, dropping (case-insensitive) duplicates
    """
    seen = set()
    merged = []
    for group in groups:
        for attribute in group:
            if attribute.lower() not in seen:
                seen.add(attribute.lower())
                merged.append(attribute)
    return merged
