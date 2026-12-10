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

import json

# BloodHound.py version, keep in sync with setup.py
COLLECTOR_VERSION = '1.9.1'

OUTPUT_VERSION = 6

# Collection method flags as used by SharpHound in the "methods" meta field
COLLECTION_METHODS = {
    'group': 1,
    'localadmin': 2,
    'gpolocalgroup': 4,
    'session': 8,
    'loggedon': 16,
    'trusts': 32,
    'acl': 64,
    'container': 128,
    'rdp': 256,
    'objectprops': 512,
    'sessionloop': 1024,
    'loggedonloop': 2048,
    'dcom': 4096,
    'spntargets': 8192,
    'psremote': 16384,
    'userrights': 32768,
    'caregistry': 65536,
    'dcregistry': 131072,
    'certservices': 262144,
    'ldapservices': 524288,
    'webclientservice': 2097152,
    'smbinfo': 4194304,
    'ntlmregistry': 8388608,
    'site': 16777216,
    'azureregistry': 33554432,
}

def methods_value(collect):
    """
    Convert a list of collection methods to the SharpHound methods bitmask
    """
    value = 0
    for method in collect:
        value |= COLLECTION_METHODS.get(method, 0)
    return value

def meta(type_name, count, methods):
    return {
        'methods': methods,
        'type': type_name,
        'count': count,
        'version': OUTPUT_VERSION,
        'collectorversion': COLLECTOR_VERSION,
    }

def dumps(type_name, count, methods):
    return json.dumps(meta(type_name, count, methods))
