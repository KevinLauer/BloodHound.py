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

import os, sys, logging, argparse, getpass, time, re, datetime, copy
from zipfile import ZipFile
from bloodhound.ad.domain import AD, ADDC
from bloodhound.ad.authentication import ADAuthentication
from bloodhound.ad.utils import ADUtils
from bloodhound.enumeration.computers import ComputerEnumerator
from bloodhound.enumeration.memberships import MembershipEnumerator
from bloodhound.enumeration.domains import DomainEnumerator
from bloodhound.enumeration.outputworker import OutputWorker
from bloodhound.enumeration.adcs import ADCSEnumerator
from bloodhound.enumeration.sites import SiteEnumerator
from bloodhound.enumeration.gpolocalgroups import GPOLocalGroupProcessor

"""
BloodHound.py is a Python port of BloodHound, designed to run on Linux and Windows.
"""
class BloodHound(object):
    def __init__(self, ad):
        self.ad = ad
        self.ldap = None
        self.pdc = None
        self.sessions = []


    def connect(self):
        if len(self.ad.dcs()) == 0:
            logging.error('Could not find a domain controller. Consider specifying a domain and/or DNS server.')
            sys.exit(1)

        if not self.ad.baseDN:
            logging.error('Could not figure out the domain to query. Please specify this manually with -d')
            sys.exit(1)

        pdc = self.ad.dcs()[0]
        logging.debug('Using LDAP server: %s', pdc)
        logging.debug('Using base DN: %s', self.ad.baseDN)

        if len(self.ad.kdcs()) > 0:
            kdc = self.ad.auth.kdc
            logging.debug('Using kerberos KDC: %s', kdc)
            logging.debug('Using kerberos realm: %s', self.ad.realm())

        # Create a domain controller object
        self.pdc = ADDC(pdc, self.ad)
        # Create an object resolver
        self.ad.create_objectresolver(self.pdc)


    def run(self, collect, num_workers=10, disable_pooling=False, timestamp="", computerfile="", cachefile=None, exclude_dcs=False, fileNamePrefix="", throttle=0, jitter=0, status_interval=0,
            port_check_timeout=1000, skip_port_check=False, skip_registry_loggedon=False):
        start_time = time.time()
        if cachefile:
            self.ad.load_cachefile(cachefile)

        # Check early if we should enumerate computers as well
        do_computer_enum = any(method in collect for method in ['localadmin', 'session', 'loggedon', 'experimental', 'rdp', 'dcom', 'psremote',
                                                                'dcregistry', 'ldapservices', 'ntlmregistry', 'smbinfo', 'webclientservice', 'userrights',
                                                                'azureregistry'])
        # Shared by the OU and domain enumeration, so GPOs are only read once
        if 'gpolocalgroup' in collect:
            gpo_processor = GPOLocalGroupProcessor(self.ad, self.pdc)
        else:
            gpo_processor = None

        if 'group' in collect or 'objectprops' in collect or 'acl' in collect or 'spntargets' in collect:
            # Fetch domains for later, computers if needed
            self.pdc.prefetch_info('objectprops' in collect, 'acl' in collect, cache_computers=do_computer_enum)
            # Initialize enumerator
            membership_enum = MembershipEnumerator(self.ad, self.pdc, collect, disable_pooling, gpo_processor)
            membership_enum.enumerate_memberships(timestamp=timestamp, fileNamePrefix=fileNamePrefix)
        elif 'container' in collect or 'gpolocalgroup' in collect:
            # Fetch domains for later, computers if needed
            self.pdc.prefetch_info('objectprops' in collect, 'acl' in collect, cache_computers=do_computer_enum)
            # Initialize enumerator
            membership_enum = MembershipEnumerator(self.ad, self.pdc, collect, disable_pooling, gpo_processor)
            membership_enum.do_container_collection(timestamp=timestamp)
        elif do_computer_enum:
            # We need to know which computers to query regardless
            # We also need the domains to have a mapping from NETBIOS -> FQDN for local admins
            self.pdc.prefetch_info('objectprops' in collect, 'acl' in collect, cache_computers=True)
        elif 'trusts' in collect or 'certservices' in collect or 'caregistry' in collect or 'site' in collect:
            # Prefetch domains
            self.pdc.get_domains('acl' in collect)
        if 'trusts' in collect or 'acl' in collect or 'objectprops' in collect or 'gpolocalgroup' in collect:
            trusts_enum = DomainEnumerator(self.ad, self.pdc)
            trusts_enum.dump_domain(collect,timestamp=timestamp,fileNamePrefix=fileNamePrefix,gpo_processor=gpo_processor)
        if gpo_processor:
            gpo_processor.close()
        if do_computer_enum:
            # If we don't have a GC server, don't use it for deconflictation
            have_gc = len(self.ad.gcs()) > 0
            computer_enum = ComputerEnumerator(self.ad, self.pdc, collect, do_gc_lookup=have_gc, computerfile=computerfile, exclude_dcs=exclude_dcs, throttle=throttle, jitter=jitter, status_interval=status_interval,
                                               port_check_timeout=port_check_timeout, skip_port_check=skip_port_check,
                                               skip_registry_loggedon=skip_registry_loggedon)
            computer_enum.enumerate_computers(self.ad.computers, num_workers=num_workers, timestamp=timestamp, fileNamePrefix=fileNamePrefix)
        if 'certservices' in collect or 'caregistry' in collect:
            adcs_enum = ADCSEnumerator(self.ad, self.pdc, collect)
            adcs_enum.enumerate_adcs(timestamp=timestamp, fileNamePrefix=fileNamePrefix)
        if 'site' in collect:
            site_enum = SiteEnumerator(self.ad, self.pdc, collect)
            site_enum.enumerate_sites(timestamp=timestamp, fileNamePrefix=fileNamePrefix)
        MembershipEnumerator.write_wellknown_principals(self.ad, collect, timestamp=timestamp, fileNamePrefix=fileNamePrefix)
        end_time = time.time()
        minutes, seconds = divmod(int(end_time-start_time),60)
        logging.info('Done in %02dM %02dS' % (minutes, seconds))

def resolve_collection_methods(methods, stealth=False):
    """
    Convert methods (string) to list of validated methods to resolve
    """
    valid_methods = ['group', 'localadmin', 'session', 'trusts', 'loggedon', 'objectprops', 'experimental', 'acl',
                     'dcom', 'rdp', 'psremote', 'container', 'certservices', 'site', 'gpolocalgroup', 'dcregistry',
                     'ldapservices', 'ntlmregistry', 'smbinfo', 'webclientservice', 'userrights', 'caregistry', 'spntargets',
                     'azureregistry']
    method_groups = {
        'default': ['group', 'localadmin', 'session', 'trusts'],
        # Similar to SharpHound, All is not really all, it excludes loggedon
        'all': ['group', 'localadmin', 'session', 'trusts', 'objectprops', 'acl', 'dcom', 'rdp', 'psremote', 'container',
                'certservices', 'site', 'gpolocalgroup', 'dcregistry', 'ldapservices', 'ntlmregistry', 'smbinfo',
                'webclientservice', 'userrights', 'caregistry', 'spntargets', 'azureregistry'],
        # DC only, does not collect to computers
        'dconly': ['group', 'trusts', 'objectprops', 'acl', 'container', 'certservices', 'site', 'gpolocalgroup'],
        # Only the methods that connect to computers
        'computeronly': ['localadmin', 'rdp', 'dcom', 'psremote', 'session', 'userrights', 'caregistry', 'dcregistry',
                         'webclientservice', 'smbinfo', 'ntlmregistry', 'azureregistry'],
        'localgroup': ['localadmin', 'rdp', 'dcom', 'psremote'],
        'none': [],
    }
    validated_methods = set()
    for method in methods.lower().split(','):
        if method in method_groups:
            validated_methods.update(method_groups[method])
        elif method in valid_methods:
            validated_methods.add(method)
        else:
            logging.error('Invalid collection method specified: %s', method)
            return False
    if stealth:
        # Like SharpHound, skip the methods that connect to many computers or need admin rights,
        # and use the local groups from GPOs instead of collecting them on the computers
        removed = validated_methods.intersection(['loggedon', 'localadmin', 'rdp', 'dcom', 'psremote',
                                                  'caregistry', 'dcregistry', 'ntlmregistry', 'azureregistry'])
        if removed:
            logging.info('Stealth collection: not collecting %s', ', '.join(sorted(removed)))
            validated_methods -= removed
            if removed.intersection(method_groups['localgroup']):
                validated_methods.add('gpolocalgroup')
    return validated_methods

def connect_domain(domain, bloodhound, args):
    """
    Connect to another domain in the forest or a trusted domain with the same credentials
    and options as the initial domain. Returns None if no domain controller was found.
    """
    auth = copy.copy(bloodhound.ad.auth)
    auth.domain = domain.lower()
    auth.kdc = None
    auth.tgt = None
    ad = AD(auth=auth, domain=domain, nameserver=args.nameserver, dns_tcp=args.dns_tcp, dns_timeout=args.dns_timeout, use_ldaps=args.use_ldaps)
    ad.ldap_filter = bloodhound.ad.ldap_filter
    ad.dns_resolve(domain=domain, options=args)
    if len(ad.dcs()) == 0 or not ad.baseDN:
        logging.warning('Could not find a domain controller for domain %s, skipping it', domain)
        return None
    if args.auth_method in ('auto', 'kerberos'):
        auth.get_tgt()
    domain_bloodhound = BloodHound(ad)
    domain_bloodhound.connect()
    # Make sure we can authenticate before the domain is collected
    domain_bloodhound.pdc.ldap_connect()
    return domain_bloodhound

def connect_other_domains(bloodhound, args):
    """
    Connect to the other domains to collect. Like SharpHound, --recursedomains follows all trusts
    recursively, while --searchforest only collects the other domains in the forest.
    """
    domains = []
    seen = set([bloodhound.ad.domain.lower()])
    queue = [bloodhound]
    while queue:
        current = queue.pop(0)
        if args.recursedomains:
            names = [ADUtils.get_entry_property(entry, 'name') for entry in current.pdc.get_trusts()]
        else:
            current.pdc.ldap_connect()
            current.pdc.get_forest_domains()
            names = [ADUtils.ldap2domain(dn) for dn in current.ad.domains]
        for name in names:
            if not name or name.lower() in seen:
                continue
            seen.add(name.lower())
            logging.info('Connecting to domain %s', name)
            try:
                domain = connect_domain(name, bloodhound, args)
            except Exception as e:
                logging.warning('Could not connect to domain %s, skipping it: %s', name, e)
                continue
            if domain is not None:
                domains.append(domain)
                if args.recursedomains:
                    queue.append(domain)
    return domains

def main():
#    logging.basicConfig(stream=sys.stderr, level=logging.INFO)

    logger = logging.getLogger()
    logger.setLevel(logging.INFO)
    stream = logging.StreamHandler(sys.stderr)
    stream.setLevel(logging.DEBUG)
    formatter = logging.Formatter('%(levelname)s: %(message)s')
#    formatter = logging.Formatter('%(asctime)s %(levelname)s: %(message)s')
    stream.setFormatter(formatter)
    logger.addHandler(stream)

    parser = argparse.ArgumentParser(add_help=True, description='Python based ingestor for BloodHound Community Edition\nFor help or reporting issues, visit https://github.com/dirkjanm/BloodHound.py', formatter_class=argparse.RawDescriptionHelpFormatter)

    parser.add_argument('-c',
                        '--collectionmethod',
                        action='store',
                        default='Default',
                        help='Which information to collect. Supported: Group, LocalAdmin, Session, '
                             'Trusts, Default (all previous), DCOnly (no computer connections), DCOM, RDP,'
                             'PSRemote, LoggedOn, Container, ObjectProps, ACL, CertServices, Site, GPOLocalGroup, '
                             'DCRegistry, LdapServices, NTLMRegistry, SmbInfo, WebClientService, '
                             'UserRights, CARegistry, SPNTargets, AzureRegistry, ComputerOnly (only methods that connect to computers), '
                             'LocalGroup (LocalAdmin, RDP, DCOM and PSRemote), None, All (all except LoggedOn). '
                             'You can specify more than one by separating them with a comma. (default: Default)')
    parser.add_argument('--stealth',
                        action='store_true',
                        help='Do not run the collection methods that connect to many computers or require admin rights '
                             '(LoggedOn, local groups and registry methods). Local groups are collected from GPOs instead.')
    parser.add_argument('-d',
                        '--domain',
                        action='store',
                        default='',
                        help='Domain to query.')
    parser.add_argument('-v',
                        action='store_true',
                        help='Enable verbose output')
    helptext = 'Specify one or more authentication options. \n' \
               'By default Kerberos authentication is used and NTLM is used as fallback. \n' \
               'Kerberos tickets are automatically requested if a password or hashes are specified.'
    auopts = parser.add_argument_group('authentication options', description=helptext)
    auopts.add_argument('-u',
                        '--username',
                        action='store',
                        help='Username. Format: username[@domain]; If the domain is unspecified, the current domain is used.')
    auopts.add_argument('-p',
                        '--password',
                        action='store',
                        help='Password')
    auopts.add_argument('-k',
                        '--kerberos',
                        action='store_true',
                        help='Use kerberos ccache file')
    auopts.add_argument('--hashes',
                        action='store',
                        help='LM:NLTM hashes')
    auopts.add_argument('-no-pass', action="store_true", help='don\'t ask for password (useful for -k)')
    auopts.add_argument('-aesKey',
                        action="store",
                        metavar="hex key",
                        help='AES key to use for Kerberos Authentication (128 or 256 bits)')
    auopts.add_argument('--auth-method',
                        choices=('auto','ntlm','kerberos'),
                        default='auto',
                        action='store',
                        help='Authentication methods. Force Kerberos or NTLM only or use auto for Kerberos with NTLM fallback')
    coopts = parser.add_argument_group('collection options')
    coopts.add_argument('-ns',
                        '--nameserver',
                        action='store',
                        help='Alternative name server to use for queries')
    coopts.add_argument('--dns-tcp',
                        action='store_true',
                        help='Use TCP instead of UDP for DNS queries')
    coopts.add_argument('--dns-timeout',
                        action='store',
                        type=int,
                        default=3,
                        help='DNS query timeout in seconds (default: 3)')
    coopts.add_argument('-dc',
                        '--domain-controller',
                        metavar='HOST',
                        action='store',
                        help='Override which DC to query (hostname)')
    coopts.add_argument('-gc',
                        '--global-catalog',
                        metavar='HOST',
                        action='store',
                        help='Override which GC to query (hostname)')
    coopts.add_argument('-w',
                        '--workers',
                        action='store',
                        type=int,
                        default=10,
                        help='Number of workers for computer enumeration (default: 10)')
    coopts.add_argument('--throttle',
                        metavar='MILLISECONDS',
                        action='store',
                        type=int,
                        default=0,
                        help='Delay in milliseconds after each computer per worker (default: 0)')
    coopts.add_argument('--jitter',
                        metavar='PERCENTAGE',
                        action='store',
                        type=int,
                        default=0,
                        help='Random percentage added to or subtracted from the throttle (default: 0)')
    coopts.add_argument('--statusinterval',
                        metavar='MILLISECONDS',
                        action='store',
                        type=int,
                        default=0,
                        help='Log the computer enumeration progress every interval in milliseconds (default: disabled)')
    coopts.add_argument('--exclude-dcs',
                        action='store_true',
                        help='Skip DCs during computer enumeration')
    coopts.add_argument('--portchecktimeout',
                        metavar='MILLISECONDS',
                        action='store',
                        type=int,
                        default=1000,
                        help='Timeout of the SMB port check in milliseconds (default: 1000)')
    coopts.add_argument('--skipportcheck',
                        action='store_true',
                        help='Skip checking if the SMB port is open before connecting to computers')
    coopts.add_argument('--skipregistryloggedon',
                        action='store_true',
                        help='Skip collecting logged on users via the remote registry for the Session method')
    coopts.add_argument('--disable-pooling',
                        action='store_true',
                        help='Don\'t use subprocesses for ACL parsing (only for debugging purposes)')
    coopts.add_argument('--disable-autogc',
                        action='store_true',
                        help='Don\'t automatically select a Global Catalog (use only if it gives errors)')
    coopts.add_argument('--zip',
                        action='store_true',
                        help='Compress the JSON output files into a zip archive')
    coopts.add_argument('--ldapfilter',
                        action='store',
                        help='LDAP filter that is added to the queries for users, groups, computers, OUs, GPOs and containers')
    coopts.add_argument('--distinguishedname',
                        action='store',
                        help='Only collect users, groups, computers, OUs, GPOs and containers below this DN')
    coopts.add_argument('-s',
                        '--searchforest',
                        action='store_true',
                        help='Also collect the other domains in the forest')
    coopts.add_argument('--recursedomains',
                        action='store_true',
                        help='Also collect all domains reachable via trusts, recursively')
    coopts.add_argument('--computerfile',
                        action='store',
                        help='File containing computer FQDNs to use as allowlist for any computer based methods')
    coopts.add_argument('--cachefile',
                        action='store',
                        help='Cache file (experimental)')
    coopts.add_argument('--ldap-channel-binding',
                        action='store_true',
                        help='Deprecated; ignored (CBT is automatic on LDAPS)')
    coopts.add_argument('--use-ldaps',
                        action='store_true',
                        help='Use LDAP over TLS on port 636 by default')
    coopts.add_argument('--ldaps-legacy-tls',
                        action='store_true',
                        help='Use TLS 1.2 and legacy ciphers for all LDAPS connections')
    coopts.add_argument('--ldapport',
                        metavar='PORT',
                        action='store',
                        type=int,
                        help='LDAP port to use instead of 389 (not used for the Global Catalog)')
    coopts.add_argument('--ldapsslport',
                        metavar='PORT',
                        action='store',
                        type=int,
                        help='LDAPS port to use instead of 636 (not used for the Global Catalog)')
    coopts.add_argument('-op',
                        '--outputprefix',
                        metavar='PREFIX_NAME',
                        action='store',
                        help='String to prepend to output file names')
    coopts.add_argument('--outputdirectory',
                        metavar='DIRECTORY',
                        action='store',
                        help='Directory to write the output files to (default: current directory)')
    coopts.add_argument('--zipfilename',
                        metavar='FILENAME',
                        action='store',
                        help='Filename of the zip archive, implies --zip')
    coopts.add_argument('--prettyprint',
                        action='store_true',
                        help='Indent the JSON output')

    args = parser.parse_args()
    logging.info('BloodHound.py for BloodHound Community Edition')
    if args.ldap_channel_binding:
        logging.warning('--ldap-channel-binding is deprecated and ignored; use --use-ldaps for LDAPS')

    if args.v is True:
        logger.setLevel(logging.DEBUG)

    if args.username is not None and args.password is not None:
        logging.debug('Authentication: username/password')
        auth = ADAuthentication(username=args.username, password=args.password, domain=args.domain, auth_method=args.auth_method, ldaps_legacy_tls=args.ldaps_legacy_tls)
    elif args.username is not None and args.password is None and args.hashes is None and args.aesKey is None and not args.no_pass:
        args.password = getpass.getpass()
        auth = ADAuthentication(username=args.username, password=args.password, domain=args.domain, auth_method=args.auth_method, ldaps_legacy_tls=args.ldaps_legacy_tls)
    elif args.username is None and (args.password is not None or args.hashes is not None):
        logging.error('Authentication: password or hashes provided without username')
        sys.exit(1)
    elif args.hashes is not None and args.username is not None:
        logging.debug('Authentication: NT hash')
        lm, nt = args.hashes.split(":")
        auth = ADAuthentication(lm_hash=lm, nt_hash=nt, username=args.username, domain=args.domain, auth_method=args.auth_method, ldaps_legacy_tls=args.ldaps_legacy_tls)
    elif args.aesKey is not None and args.username is not None:
        logging.debug('Authentication: Kerberos AES')
        auth = ADAuthentication(username=args.username, domain=args.domain, aeskey=args.aesKey, auth_method=args.auth_method, ldaps_legacy_tls=args.ldaps_legacy_tls)
    else:
        if not args.kerberos:
            parser.print_help()
            sys.exit(1)
        else:
            if not args.username:
                logging.error('Specifying the username explicitly is required for Kerberos ccache authentication')
                sys.exit(1)
            logging.debug('Authentication: Kerberos ccache')
            args.auth_method = 'kerberos'
            auth = ADAuthentication(username=args.username, password=args.password, domain=args.domain, auth_method=args.auth_method, ldaps_legacy_tls=args.ldaps_legacy_tls)

    auth.ldap_port = args.ldapport
    auth.ldap_ssl_port = args.ldapsslport

    ad = AD(auth=auth, domain=args.domain, nameserver=args.nameserver, dns_tcp=args.dns_tcp, dns_timeout=args.dns_timeout, use_ldaps=args.use_ldaps)
    if args.ldapfilter:
        # The filter is added to other filters, so it needs to be enclosed in parentheses
        ad.ldap_filter = args.ldapfilter if args.ldapfilter.startswith('(') else '(%s)' % args.ldapfilter
    if args.distinguishedname:
        ad.search_base = args.distinguishedname
    # Resolve collection methods
    collect = resolve_collection_methods(args.collectionmethod, args.stealth)
    if collect is False:
        return
    logging.debug('Resolved collection methods: %s', ', '.join(list(collect)))

    logging.debug('Using DNS to retrieve domain information')
    ad.dns_resolve(domain=args.domain, options=args)

    # Override the detected DC / GC if specified
    if args.domain_controller:
        if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', args.domain_controller):
            logging.error('The specified domain controller %s looks like an IP address, but requires a hostname (FQDN).\n'\
                          'Use the -ns flag to specify a DNS server IP if the hostname does not resolve on your default nameserver.',
                          args.domain_controller)
            sys.exit(1)
        ad.override_dc(args.domain_controller)
        logging.debug('Using supplied domain controller as KDC')
        auth.set_kdc(args.domain_controller)

    if args.global_catalog:
        if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', args.global_catalog):
            logging.error('The specified global catalog server %s looks like an IP address, but requires a hostname (FQDN).\n'\
                          'Use the -ns flag to specify a DNS server IP if the hostname does not resolve on your default nameserver.',
                          args.global_catalog)
            sys.exit(1)
        ad.override_gc(args.global_catalog)

    if args.auth_method in ('auto', 'kerberos'):
        if args.kerberos is True:
            if not auth.load_ccache():
                logging.debug('Could not load ticket from ccache, trying to request a TGT instead')
                auth.get_tgt()
        else:
            auth.get_tgt()

    # For adding timestamp prefix to the outputfiles 
    timestamp = datetime.datetime.fromtimestamp(time.time()).strftime('%Y%m%d%H%M%S') + "_"
    OutputWorker.pretty_print = args.prettyprint
    if args.outputdirectory:
        # Input files are relative to the original working directory
        if args.computerfile:
            args.computerfile = os.path.abspath(args.computerfile)
        if args.cachefile:
            args.cachefile = os.path.abspath(args.cachefile)
        os.makedirs(args.outputdirectory, exist_ok=True)
        os.chdir(args.outputdirectory)
    bloodhound = BloodHound(ad)
    bloodhound.connect()
    domains = [bloodhound]
    if args.searchforest or args.recursedomains:
        domains += connect_other_domains(bloodhound, args)
    for domain in domains:
        if args.searchforest or args.recursedomains:
            # Prevent the output files of the domains from overwriting each other
            file_timestamp = timestamp + domain.ad.domain.lower() + '_'
        else:
            file_timestamp = timestamp
        domain.run(collect=collect,
                   num_workers=args.workers,
                   disable_pooling=args.disable_pooling,
                   timestamp=file_timestamp,
                   computerfile=args.computerfile,
                   cachefile=args.cachefile,
                   exclude_dcs=args.exclude_dcs,
                   fileNamePrefix=args.outputprefix,
                   throttle=args.throttle,
                   jitter=args.jitter,
                   status_interval=args.statusinterval,
                   port_check_timeout=args.portchecktimeout,
                   skip_port_check=args.skipportcheck,
                   skip_registry_loggedon=args.skipregistryloggedon)
    #If args --zip is true, the compress output  
    if args.zip or args.zipfilename:
        if args.zipfilename:
            zip_filename = args.zipfilename
        elif args.outputprefix != None:
            zip_filename = args.outputprefix + "_" + timestamp + "bloodhound.zip"
        else:
            zip_filename = timestamp + "bloodhound.zip"
        logging.info("Compressing output into " + zip_filename)
        # Get a list of files in the current dir
        list_of_files = os.listdir(os.getcwd())
        # Create handle to zip file with timestamp prefix
        if(args.outputprefix!=None):
            with ZipFile(zip_filename,'w') as zip:
                # For each of those files we fetched
                for each_file in list_of_files:
                    # If the files starts with the current timestamp and ends in json
                    if each_file.startswith(args.outputprefix) and each_file.endswith("json"):
                        # Write it to the zip
                        zip.write(each_file)
                        # Remove it from disk
                        os.remove(each_file)
        else:
            with ZipFile(zip_filename,'w') as zip:
                # For each of those files we fetched
                for each_file in list_of_files:
                    # If the files starts with the current timestamp and ends in json
                    if each_file.startswith(timestamp) and each_file.endswith("json"):
                        # Write it to the zip
                        zip.write(each_file)
                        # Remove it from disk
                        os.remove(each_file)



if __name__ == '__main__':
    main()
