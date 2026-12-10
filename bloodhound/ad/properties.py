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
Helper functions to convert LDAP attribute values to BloodHound object properties
"""

import calendar
import uuid
from datetime import datetime, timezone

# Difference between the FILETIME epoch (1601) and the unix epoch in 100 ns intervals
FILETIME_EPOCH_DIFFERENCE = 116444736000000000
MAX_FILETIME = 2650467743999999999

# userAccountControl flags
UAC_SCRIPT = 0x00000001
UAC_ACCOUNTDISABLE = 0x00000002
UAC_LOCKOUT = 0x00000010
UAC_PASSWD_NOTREQD = 0x00000020
UAC_PASSWD_CANT_CHANGE = 0x00000040
UAC_ENCRYPTED_TEXT_PWD_ALLOWED = 0x00000080
UAC_DONT_EXPIRE_PASSWORD = 0x00010000
UAC_SMARTCARD_REQUIRED = 0x00040000
UAC_TRUSTED_FOR_DELEGATION = 0x00080000
UAC_NOT_DELEGATED = 0x00100000
UAC_USE_DES_KEY_ONLY = 0x00200000
UAC_DONT_REQ_PREAUTH = 0x00400000
UAC_PASSWORD_EXPIRED = 0x00800000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x01000000
UAC_SERVER_TRUST_ACCOUNT = 0x00002000
UAC_PARTIAL_SECRETS_ACCOUNT = 0x04000000

# msDS-SupportedEncryptionTypes flags
KERBEROS_ENCRYPTION_TYPES = (
    (0x01, 'DES-CBC-CRC'),
    (0x02, 'DES-CBC-MD5'),
    (0x04, 'RC4-HMAC-MD5'),
    (0x08, 'AES128-CTS-HMAC-SHA1-96'),
    (0x10, 'AES256-CTS-HMAC-SHA1-96'),
)

def to_int(value):
    """
    Convert an LDAP value (int/str/bytes) to int, or None
    """
    if value is None or value == []:
        return None
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode('utf-8', 'ignore')
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def filetime_to_unix(value):
    """
    Convert a Windows FILETIME (100 ns since 1 Jan 1601) to a unix timestamp.
    Missing or out of range values are returned as -1, zero (never) stays zero.
    """
    seconds = to_int(value)
    if seconds is None:
        return -1
    if seconds == 0:
        return 0
    if seconds < 0 or seconds > MAX_FILETIME:
        return -1
    return (seconds - FILETIME_EPOCH_DIFFERENCE) // 10000000


def timestamp_to_unix(value):
    """
    Convert a GeneralizedTime string or datetime to a unix timestamp, or 0 if
    it cannot be parsed
    """
    if value is None:
        return 0
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode('utf-8', 'ignore')
    if isinstance(value, str):
        text = value.strip()
        if text.endswith('Z'):
            text = text[:-1]
        try:
            parsed = datetime.strptime(text[:14], '%Y%m%d%H%M%S')
        except (TypeError, ValueError):
            return 0
        return calendar.timegm(parsed.timetuple())
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        return calendar.timegm(value.timetuple())
    return 0


def group_scope(group_type):
    """
    Return the group scope (Universal, DomainLocal, Global) for a groupType value
    """
    group_type = to_int(group_type) or 0
    if group_type & 0x8:
        return 'Universal'
    if group_type & 0x4:
        return 'DomainLocal'
    if group_type & 0x2:
        return 'Global'
    return 'Unknown'


def encryption_types(value):
    """
    Return the names of the Kerberos encryption types in msDS-SupportedEncryptionTypes
    """
    encryption_types_int = to_int(value)
    if encryption_types_int is None:
        return None

    names = []
    if encryption_types_int == 0:
        names.append('Not defined')
    for bit, name in KERBEROS_ENCRYPTION_TYPES:
        if encryption_types_int & bit:
            names.append(name)
    return names


def user_account_control_flags(value):
    """
    Return the properties derived from the userAccountControl flags
    """
    flags = to_int(value) or 0
    return {
        'sensitive': bool(flags & UAC_NOT_DELEGATED),
        'dontreqpreauth': bool(flags & UAC_DONT_REQ_PREAUTH),
        'passwordnotreqd': bool(flags & UAC_PASSWD_NOTREQD),
        'unconstraineddelegation': bool(flags & UAC_TRUSTED_FOR_DELEGATION),
        'pwdneverexpires': bool(flags & UAC_DONT_EXPIRE_PASSWORD),
        'enabled': not bool(flags & UAC_ACCOUNTDISABLE),
        'trustedtoauth': bool(flags & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION),
        'smartcardrequired': bool(flags & UAC_SMARTCARD_REQUIRED),
        'encryptedtextpwdallowed': bool(flags & UAC_ENCRYPTED_TEXT_PWD_ALLOWED),
        'usedeskeyonly': bool(flags & UAC_USE_DES_KEY_ONLY),
        'logonscriptenabled': bool(flags & UAC_SCRIPT),
        'lockedout': bool(flags & UAC_LOCKOUT),
        'passwordcantchange': bool(flags & UAC_PASSWD_CANT_CHANGE),
        'passwordexpired': bool(flags & UAC_PASSWORD_EXPIRED),
        'isdc': bool(flags & UAC_SERVER_TRUST_ACCOUNT),
        'isreadonlydc': bool(flags & UAC_PARTIAL_SECRETS_ACCOUNT),
        'useraccountcontrol': flags,
    }


def guid_to_string(value):
    """
    Return an uppercase GUID string without braces, or None
    """
    if value is None or value == []:
        return None
    if isinstance(value, uuid.UUID):
        return str(value).upper()
    if isinstance(value, (bytes, bytearray)):
        if len(value) != 16:
            return None
        return str(uuid.UUID(bytes_le=bytes(value))).upper()
    text = str(value).strip()
    if not text:
        return None
    if text.startswith('{'):
        text = text[1:]
    if text.endswith('}'):
        text = text[:-1]
    return text.upper() or None


def nano_duration(duration):
    """
    Convert an AD duration (negative 100 ns intervals) to a readable string,
    such as "42 days". Returns None for positive (invalid) values.
    """
    ticks = to_int(duration)
    if ticks is None:
        return None
    # The minimum int64 value means the duration never expires
    if ticks == -9223372036854775808:
        return 'Forever'
    if ticks > 0:
        return None

    ticks = abs(ticks)
    days, remainder = divmod(ticks, 864000000000)
    hours, remainder = divmod(remainder, 36000000000)
    minutes, remainder = divmod(remainder, 600000000)
    seconds = remainder // 10000000

    components = []
    if days > 0:
        components.append('%d %s' % (days, 'day' if days == 1 else 'days'))
    if hours > 0:
        components.append('%d %s' % (hours, 'hour' if hours == 1 else 'hours'))
    if minutes > 0:
        components.append('%d %s' % (minutes, 'minute' if minutes == 1 else 'minutes'))
    if seconds > 0:
        components.append('%d %s' % (seconds, 'second' if seconds == 1 else 'seconds'))
    return ', '.join(components)


def common_properties(object_class, description, when_created, object_guid):
    """
    Properties that are present on every object type. Optional values are
    only added when they are set.
    """
    props = {'objectclass': object_class or []}
    if description is not None:
        props['description'] = description
    if when_created is not None:
        props['whencreated'] = timestamp_to_unix(when_created)
    guid = guid_to_string(object_guid)
    if guid:
        props['objectguid'] = guid
    return props

def flags_to_string(value, flags):
    """
    Convert a flags value to a string in the same way as .NET does for [Flags]
    enums, for example "ReadProperty, WriteProperty". The flags are a list of
    (name, value) pairs, sorted by value.
    """
    for name, flag in flags:
        if value == flag:
            return name
    names = []
    remaining = value
    # Match the largest flags first, then output them in ascending order
    for name, flag in reversed(flags):
        if flag and remaining & flag == flag:
            remaining &= ~flag
            names.insert(0, name)
    # Values that do not consist of known flags are formatted as a number
    if remaining or not names:
        return str(value)
    return ', '.join(names)

def strip_first_rdn(distinguished_name):
    """
    Get the DN of the parent object by removing the first RDN, taking
    escaped commas into account
    """
    index = distinguished_name.find(',')
    while index > 0 and distinguished_name[index - 1] == '\\':
        index = distinguished_name.find(',', index + 1)
    if index < 0:
        return ''
    return distinguished_name[index + 1:]
