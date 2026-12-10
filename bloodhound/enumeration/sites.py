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
from bloodhound.ad.utils import ADUtils
from bloodhound.enumeration.configuration import ConfigurationEnumerator

class SiteEnumerator(ConfigurationEnumerator):
    """
    Class to enumerate the AD sites, the servers (DCs) in these sites and the subnets
    """
    def get_sites(self, base):
        sites = []
        for entry in self.search('(objectClass=site)', ['gPLink'], base):
            data = self.get_base_object(entry, 'site')
            data['Links'] = []
            data['ChildObjects'] = []
            for gplink_dn, option in ADUtils.parse_gplink_string(ADUtils.get_entry_property(entry, 'gPLink', '')):
                # Only enabled links
                if option == 0 or option == 2:
                    gpo = self.addomain.get_dn_from_cache_or_ldap(gplink_dn)
                    if gpo:
                        data['Links'].append({'IsEnforced': option == 2, 'GUID': gpo['ObjectIdentifier']})
                    else:
                        logging.warning('Could not resolve GPO link to %s', gplink_dn)
            # Cache the site, since the servers and subnets are contained by it
            self.addomain.dncache[data['Properties']['distinguishedname']] = {
                'ObjectIdentifier': data['ObjectIdentifier'],
                'ObjectType': 'Site'
            }
            sites.append(data)
        return sites

    def get_site_servers(self, base):
        servers = []
        for entry in self.search('(objectClass=server)', ['dNSHostName', 'serverReference'], base):
            # Servers are stored in CN=Servers,CN=<site>, but are contained by the site itself
            site_dn = ADUtils.get_entry_property(entry, 'distinguishedName').split(',', 2)[2]
            data = self.get_base_object(entry, 'siteserver', site_dn)
            data['Properties']['name'] = ADUtils.get_entry_property(entry, 'dNSHostName', '').upper()
            data['Properties']['dnshostname'] = ADUtils.get_entry_property(entry, 'dNSHostName')
            data['Properties']['serverreference'] = ADUtils.get_entry_property(entry, 'serverReference')
            data['ServerIs'] = None
            if data['Properties']['serverreference']:
                computer = self.addomain.get_dn_from_cache_or_ldap(data['Properties']['serverreference'])
                if computer and computer['ObjectType'] == 'Computer':
                    data['ServerIs'] = computer
            servers.append(data)
        return servers

    def get_site_subnets(self, base):
        subnets = []
        for entry in self.search('(objectClass=subnet)', ['siteObject', 'canonicalName'], base):
            # Subnets are contained by the site they belong to
            site_dn = ADUtils.get_entry_property(entry, 'siteObject')
            data = self.get_base_object(entry, 'sitesubnet', site_dn)
            data['Properties']['cn'] = ADUtils.get_entry_property(entry, 'canonicalName')
            data['Properties']['siteobject'] = site_dn
            subnets.append(data)
        return subnets

    def enumerate_sites(self, timestamp="", fileNamePrefix=""):
        base = 'CN=Sites,%s' % self.addc.get_configuration_naming_context()
        objects = {
            'sites': self.get_sites(base),
            'siteservers': self.get_site_servers(base),
            'sitesubnets': self.get_site_subnets(base),
        }
        self.write_objects(objects, timestamp, fileNamePrefix)
