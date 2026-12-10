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
import codecs
import json
from bloodhound.ad.utils import ADUtils, AceResolver
from bloodhound.ad.trusts import ADDomainTrust
from bloodhound.ad.properties import nano_duration, to_int
from bloodhound.enumeration.acls import parse_binary_acl, get_owner_rights_properties
from bloodhound.enumeration.metadata import meta, methods_value

class DomainEnumerator(object):
    """
    Class to enumerate trusts in the domain.
    Contains the dumping functions which
    methods from the bloodhound.ad module.
    """
    def __init__(self, addomain, addc):
        """
        Trusts enumeration. Enumerates all trusts between the source domain
        and other domains/forests.
        """
        self.addomain = addomain
        self.addc = addc

    def dump_domain(self, collect, timestamp="", filename='domains.json', fileNamePrefix="", gpo_processor=None):
        if (fileNamePrefix != None):
            filename = fileNamePrefix + "_" + timestamp + filename
        else:
            filename = timestamp + filename
        """
        Dump trusts. This is currently the only domain info we support, so
        this function handles the entire domain dumping.
        """
        if 'trusts' in collect:
            entries = self.addc.get_trusts()
        else:
            entries = []

        try:
            logging.debug('Opening file for writing: %s' % filename)
            out = codecs.open(filename, 'w', 'utf-8')
        except:
            logging.warning('Could not write file: %s' % filename)
            return

        # If the logging level is DEBUG, we ident the objects
        if logging.getLogger().getEffectiveLevel() == logging.DEBUG:
            indent_level = 1
        else:
            indent_level = None

        # Todo: fix this properly. Current code is quick fix to work with domains
        # that have custom casing in their DN
        domain_object = None
        for domain in self.addomain.domains.keys():
            if domain.lower() == self.addomain.baseDN.lower():
                domain_object = self.addomain.domains[domain]
                break

        if not domain_object:
            logging.error('Could not find domain object. Aborting domain enumeration')
            return

        # Initialize json structure
        datastruct = {
            "data": [],
            "meta": meta('domains', 0, methods_value(collect))
        }
        # Get functional level
        level_id = ADUtils.get_entry_property(domain_object, 'msds-behavior-version')
        try:
            functional_level = ADUtils.FUNCTIONAL_LEVELS[int(level_id)]
        except KeyError:
            functional_level = 'Unknown'

        domain = {
            "ObjectIdentifier": domain_object['attributes']['objectSid'],
            "ForestRootIdentifier": self.addc.get_forest_root()[1],
            "ContainedBy": None,
            "Properties": {
                "name": self.addomain.domain.upper(),
                "domain": self.addomain.domain.upper(),
                "domainsid": ADUtils.get_entry_property(domain_object, 'objectSid'),
                "distinguishedname": ADUtils.get_entry_property(domain_object, 'distinguishedName').upper(),
                "functionallevel": functional_level,
                "highvalue": True,
                "isaclprotected": False,
                "collected": True,
                "dsheuristics": self.addc.get_ds_heuristics(),
                "machineaccountquota": ADUtils.get_entry_property(domain_object, "ms-DS-MachineAccountQuota"),
                "expirepasswordsonsmartcardonlyaccounts": ADUtils.get_entry_property(domain_object, "msDS-ExpirePasswordsOnSmartCardOnlyAccounts"),
                "minpwdlength": ADUtils.get_entry_property(domain_object, "minPwdLength"),
                "pwdproperties": ADUtils.get_entry_property(domain_object, "pwdProperties"),
                "pwdhistorylength": ADUtils.get_entry_property(domain_object, "pwdHistoryLength"),
                "lockoutthreshold": ADUtils.get_entry_property(domain_object, "lockoutThreshold"),
                "minpwdage": nano_duration(ADUtils.get_entry_property(domain_object, "minPwdAge", raw=True)),
                "maxpwdage": nano_duration(ADUtils.get_entry_property(domain_object, "maxPwdAge", raw=True)),
                "lockoutduration": nano_duration(ADUtils.get_entry_property(domain_object, "lockoutDuration", raw=True)),
                # This one is not converted to a duration string by SharpHound
                "lockoutobservationwindow": to_int(ADUtils.get_entry_property(domain_object, "lockOutObservationWindow", raw=True)),
            },
            "Trusts": [],
            "Aces": [],
            # The below is all for GPO collection, unsupported as of now.
            "Links": [],
            "ChildObjects": [],
            "GPOChanges": {
                "AffectedComputers": [],
                "DcomUsers": [],
                "LocalAdmins": [],
                "PSRemoteUsers": [],
                "RemoteDesktopUsers": []
            },
            "IsDeleted": False,
        }
        domain['Properties'].update(ADUtils.get_common_properties(domain_object))
        for netbios_name, entry in self.addomain.nbdomains.items():
            if entry is domain_object:
                domain['Properties']['netbios'] = netbios_name

        if 'container' in collect:
            for childentry in self.addc.get_childobjects(ADUtils.get_entry_property(domain_object, 'distinguishedName')):
                if ADUtils.is_filtered_container_child(ADUtils.get_entry_property(childentry, 'distinguishedName')):
                    continue
                resolved_childentry = ADUtils.resolve_ad_entry(childentry)
                out_object = {
                    "ObjectIdentifier": resolved_childentry['objectid'],
                    "ObjectType": resolved_childentry['type'],
                }
                domain["ChildObjects"].append(out_object)

        if 'acl' in collect:
            resolver = AceResolver(self.addomain, self.addomain.objectresolver)
            _, aces = parse_binary_acl(domain, 'domain', ADUtils.get_entry_property(domain_object, 'nTSecurityDescriptor'), self.addc.objecttype_guid_map)
            domain['Aces'] = resolver.resolve_aces(aces)
            domain['Properties'].update(get_owner_rights_properties(domain['Aces']))

        if 'trusts' in collect:
            num_entries = 0
            for entry in entries:
                num_entries += 1
                trust = ADDomainTrust(ADUtils.get_entry_property(entry, 'name'), ADUtils.get_entry_property(entry, 'trustDirection'), ADUtils.get_entry_property(entry, 'trustType'), ADUtils.get_entry_property(entry, 'trustAttributes'), ADUtils.get_entry_property(entry, 'securityIdentifier'))
                domain['Trusts'].append(trust.to_output())

            logging.info('Found %u trusts', num_entries)


        if 'container' in collect:
            for gplink_dn, option in ADUtils.parse_gplink_string(ADUtils.get_entry_property(domain_object, 'gPLink', '')):
                if option == 0 or option == 2:
                    link = dict()
                    link['IsEnforced'] = option == 2
                    try:
                        link['GUID'] = self.addomain.get_dn_from_cache_or_ldap(gplink_dn.upper())['ObjectIdentifier']
                        domain['Links'].append(link)
                    except TypeError:
                        logging.warning('Could not resolve GPO link to {0}'.format(gplink_dn))

        if gpo_processor:
            domain['GPOChanges'] = gpo_processor.get_gpo_changes(ADUtils.get_entry_property(domain_object, 'gPLink', ''),
                                                                 ADUtils.get_entry_property(domain_object, 'distinguishedName'))

        # Single domain only
        datastruct['meta']['count'] = 1
        datastruct['data'].append(domain)

        json.dump(datastruct, out, indent=indent_level)
        logging.debug('Finished writing domain info')
        out.close()
