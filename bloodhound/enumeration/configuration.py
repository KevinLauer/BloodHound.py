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
from ldap3 import SUBTREE
from bloodhound.ad.utils import ADUtils, AceResolver
from bloodhound.enumeration.acls import parse_binary_acl, get_owner_rights_properties
from bloodhound.enumeration.metadata import methods_value
from bloodhound.enumeration.outputworker import OutputWorker

class ConfigurationEnumerator(object):
    """
    Base class to enumerate objects in the configuration partition. These objects
    are shared by the forest, so they belong to the forest root domain.
    """
    def __init__(self, addomain, addc, collect):
        self.addomain = addomain
        self.addc = addc
        self.collect = collect
        self.aceresolver = AceResolver(addomain, addomain.objectresolver)
        self.domain, self.domainsid = addc.get_forest_root()

    def search(self, search_filter, attributes, search_base, search_scope=SUBTREE):
        attributes = ['objectClass', 'objectGUID', 'distinguishedName', 'name', 'whenCreated', 'description'] + attributes
        if 'acl' in self.collect:
            attributes.append('nTSecurityDescriptor')
        return self.addc.search(search_filter,
                                attributes,
                                search_base=search_base,
                                search_scope=search_scope,
                                query_sd='acl' in self.collect)

    def get_base_object(self, entry, entrytype, parent_dn=None):
        """
        Get the properties, ACL and container that are common for all object types.
        By default the object is contained by its parent object, unless parent_dn is given.
        """
        distinguishedname = ADUtils.get_entry_property(entry, 'distinguishedName')
        data = {
            'ObjectIdentifier': ADUtils.get_entry_property(entry, 'objectGUID')[1:-1].upper(),
            'Properties': {
                'domain': self.domain,
                'name': ('%s@%s' % (ADUtils.get_entry_property(entry, 'name'), self.domain)).upper(),
                'distinguishedname': distinguishedname.upper(),
                'domainsid': self.domainsid,
            },
            'Aces': [],
            'ContainedBy': None,
            'IsDeleted': False,
            'IsACLProtected': False,
        }
        data['Properties'].update(ADUtils.get_common_properties(entry))
        if 'container' in self.collect:
            if parent_dn:
                data['ContainedBy'] = self.addomain.get_dn_from_cache_or_ldap(parent_dn)
            else:
                data['ContainedBy'] = self.addomain.get_parent_object(distinguishedname)
        if 'acl' in self.collect:
            _, aces = parse_binary_acl(data, entrytype, ADUtils.get_entry_property(entry, 'nTSecurityDescriptor', raw=True),
                                       self.addc.objecttype_guid_map)
            data['Aces'] = self.aceresolver.resolve_aces(aces, self.domain)
            data['Properties'].update(get_owner_rights_properties(data['Aces']))
        return data

    def write_objects(self, objects, timestamp="", fileNamePrefix=""):
        """
        Write the objects to a file per type. The objects are given as dict of type -> list of objects
        """
        methods = methods_value(self.collect)
        for enumtype, records in objects.items():
            if fileNamePrefix != None:
                filename = fileNamePrefix + '_' + timestamp + enumtype + '.json'
            else:
                filename = timestamp + enumtype + '.json'
            logging.info('Found %d %s', len(records), enumtype)
            OutputWorker.add_objects(records, enumtype, filename, methods)
