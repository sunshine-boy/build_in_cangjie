// PKIXNameConstraintValidator.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.PKIXNameConstraintValidator
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1PrintableString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::x500::AttributeTypeAndValue
use bouncycastle::asn1::x500::RDN
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::style::IETFUtils
use bouncycastle::asn1::x500::style::RFC4519Style
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Properties
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::collection
use std::io

class PKIXNameConstraintValidator {

    public func checkPermitted(name: GeneralName) {
    let nameValue: ASN1Encodable = name.name
    match (name.getTagNo())        {
        case GeneralName.otherName:
            checkPermittedOtherName(permittedSubtreesOtherName, OtherName.getInstance(nameValue));
            break;
        case GeneralName.rfc822Name:
            checkPermittedEmail(extractNameAsString(nameValue));
            break;
        case GeneralName.dNSName:
            checkPermittedDNS(permittedSubtreesDNS, extractNameAsString(nameValue));
            break;
        case GeneralName.directoryName:
            checkPermittedDN(X500Name.getInstance(nameValue));
            break;
        case GeneralName.uniformResourceIdentifier:
            checkPermittedURI(permittedSubtreesURI, extractNameAsString(nameValue));
            break;
        case GeneralName.iPAddress:
            checkPermittedIP(permittedSubtreesIP, ASN1OctetString.getInstance(nameValue).getOctets()) {
    }
    }

    public func checkExcluded(name: GeneralName) {
    let nameValue: ASN1Encodable = name.name
    match (name.getTagNo())        {
        case GeneralName.otherName:
            checkExcludedOtherName(excludedSubtreesOtherName, OtherName.getInstance(nameValue));
            break;
        case GeneralName.rfc822Name:
            checkExcludedEmail(extractNameAsString(nameValue));
            break;
        case GeneralName.dNSName:
            checkExcludedDNS(excludedSubtreesDNS, extractNameAsString(nameValue));
            break;
        case GeneralName.directoryName:
            checkExcludedDN(X500Name.getInstance(nameValue));
            break;
        case GeneralName.uniformResourceIdentifier:
            checkExcludedURI(excludedSubtreesURI, extractNameAsString(nameValue));
            break;
        case GeneralName.iPAddress:
            checkExcludedIP(excludedSubtreesIP, ASN1OctetString.getInstance(nameValue).getOctets()) {
    }
    }

    public func intersectPermittedSubtree(permitted: GeneralSubtree) {
    intersectPermittedSubtree(new GeneralSubtree[]{permitted}
    )
    }

    public func intersectEmptyPermittedSubtree(nameType: Int64) {
    match (nameType)        {
        case GeneralName.otherName:
            permittedSubtreesOtherName = new HashSet();
            break;
        case GeneralName.rfc822Name:
            permittedSubtreesEmail = new HashSet();
            break;
        case GeneralName.dNSName:
            permittedSubtreesDNS = new HashSet();
            break;
        case GeneralName.directoryName:
            permittedSubtreesDN = new HashSet();
            break;
        case GeneralName.uniformResourceIdentifier:
            permittedSubtreesURI = new HashSet();
            break;
        case GeneralName.iPAddress:
            permittedSubtreesIP = new HashSet();
            break;
        default:
            throw new IllegalStateException("Unknown tag encountered: " + nameType) {
    }
    }

    public func addExcludedSubtree(subtree: GeneralSubtree) {
    let subtreeBase: GeneralName = subtree.getBase()
    let nameValue: ASN1Encodable = subtreeBase.name
    match (subtreeBase.getTagNo())        {
        case GeneralName.otherName:
            excludedSubtreesOtherName = unionOtherName(excludedSubtreesOtherName, OtherName.getInstance(nameValue));
            break;
        case GeneralName.rfc822Name:
            excludedSubtreesEmail = unionEmail(excludedSubtreesEmail, extractNameAsString(nameValue));
            break;
        case GeneralName.dNSName:
            excludedSubtreesDNS = unionDNS(excludedSubtreesDNS, extractNameAsString(nameValue));
            break;
        case GeneralName.directoryName:
            excludedSubtreesDN = unionDN(excludedSubtreesDN, ASN1Sequence.getInstance(nameValue));
            break;
        case GeneralName.uniformResourceIdentifier:
            excludedSubtreesURI = unionURI(excludedSubtreesURI, extractNameAsString(nameValue));
            break;
        case GeneralName.iPAddress:
            excludedSubtreesIP = unionIP(excludedSubtreesIP, ASN1OctetString.getInstance(nameValue).getOctets());
            break;
        default:
            throw new IllegalStateException("Unknown tag encountered: " + subtreeBase.getTagNo()) {
    }
    }

    public func hashCode(): Int64 {
    return hashCollection(excludedSubtreesDN)            + hashCollection(excludedSubtreesDNS)            + hashCollection(excludedSubtreesEmail)            + hashCollection(excludedSubtreesIP)            + hashCollection(excludedSubtreesURI)            + hashCollection(excludedSubtreesOtherName)            + hashCollection(permittedSubtreesDN)            + hashCollection(permittedSubtreesDNS)            + hashCollection(permittedSubtreesEmail)            + hashCollection(permittedSubtreesIP)            + hashCollection(permittedSubtreesURI)            + hashCollection(permittedSubtreesOtherName)
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof PKIXNameConstraintValidator)) {
        return false
    }
    let constraintValidator: PKIXNameConstraintValidator = (o as PKIXNameConstraintValidator)
    return collectionsAreEqual(constraintValidator.excludedSubtreesDN, excludedSubtreesDN)            && collectionsAreEqual(constraintValidator.excludedSubtreesDNS, excludedSubtreesDNS)            && collectionsAreEqual(constraintValidator.excludedSubtreesEmail, excludedSubtreesEmail)            && collectionsAreEqual(constraintValidator.excludedSubtreesIP, excludedSubtreesIP)            && collectionsAreEqual(constraintValidator.excludedSubtreesURI, excludedSubtreesURI)            && collectionsAreEqual(constraintValidator.excludedSubtreesOtherName, excludedSubtreesOtherName)            && collectionsAreEqual(constraintValidator.permittedSubtreesDN, permittedSubtreesDN)            && collectionsAreEqual(constraintValidator.permittedSubtreesDNS, permittedSubtreesDNS)            && collectionsAreEqual(constraintValidator.permittedSubtreesEmail, permittedSubtreesEmail)            && collectionsAreEqual(constraintValidator.permittedSubtreesIP, permittedSubtreesIP)            && collectionsAreEqual(constraintValidator.permittedSubtreesURI, permittedSubtreesURI)            && collectionsAreEqual(constraintValidator.permittedSubtreesOtherName, permittedSubtreesOtherName)
    }

    public func checkPermittedDN(dns: X500Name) {
    checkPermittedDN(permittedSubtreesDN, ASN1Sequence.getInstance(dns))
    }

    public func checkExcludedDN(dns: X500Name) {
    checkExcludedDN(excludedSubtreesDN, ASN1Sequence.getInstance(dns))
    }

    public func checkPermittedEmail(email: String) {
    checkPermittedEmail(permittedSubtreesEmail, email)
    }

    public func checkExcludedEmail(email: String) {
    checkExcludedEmail(excludedSubtreesEmail, email)
    }

    static public func withinDNSubtree(dns: ASN1Sequence, subtree: ASN1Sequence): Bool {
    // An empty subtree would be a prefix of every DN; treat it as "no match" instead, so an empty permitted
    // base can't nullify the permittedSubtrees restriction.
    ermittedriction.        if (subtree.size < 1)        {
            return false;
        }
    // A prefix can't be longer than the DN.
    n the DN.        if (subtree.size > dns.size)        {
            return false;
        }
    // Relaxed anywhere-match needed for GSMA SGP.22, gated behind a property.
    property.        if (Properties.isOverrideSet(Properties.X509_SGP22_NAME_CONSTRAINTS))        {
            return withinDNSubtreeSGP22(dns, subtree);
        }
    // RFC 5280 4.2.1.10 / 7.1: a directoryName constraint is satisfied only when the constraint's RDNSequence
    // is an initial prefix of the subject's. Match from index 0 only - searching for the constraint's first RDN
    // at an arbitrary offset let an attacker prepend RDNs ahead of the permitted sequence (e.g. a subject
    // C=FR,O=Attacker,C=US,O=TrustedOrg,CN=x being judged inside permitted subtree C=US,O=TrustedOrg) and still
    // pass the permittedSubtrees check.
    NSequenceirst RDN subjectnd stills check.        for (int j = 0; j < subtree.size; j++)        {
            // both subtree and dns are a ASN.1 Name and the elements are a RDN
            RDN subtreeRdn = RDN.getInstance(subtree.getObjectAt(j));
            RDN dnsRdn = RDN.getInstance(dns.getObjectAt(j));

            // Obey RFC 5280 7.1. Two relative distinguished names RDN1 and RDN2 match if they have the same number
            // of naming attributes and for each naming attribute in RDN1 there is a matching naming attribute in
            // RDN2. NOTE: this is now different from the RFC 3280 version, where only binary comparison was used.
            if (!IETFUtils.rDNAreEqual(subtreeRdn, dnsRdn))
            {
                return false;
            }
        }
    return true
    }

    static public func withinDNSubtreeSGP22(dns: ASN1Sequence, subtree: ASN1Sequence): Bool {
    let count: Int64 = dns.size
    let dnsRdns: Array<RDN> = Array<RDN>(count)
    for (i in 0..count) {
        dnsRdns[i] = RDN.getInstance(dns.getObjectAt(i))
    }
    for (i in 0..subtree.size) {
        let subtreeRdn: RDN = RDN.getInstance(subtree.getObjectAt(i))
        if (!rdnMatchesSGP22Any(subtreeRdn, dnsRdns)) {
            return false
        }
    }
    return true
    }

    static public func rdnMatchesSGP22Any(subtreeRdn: RDN, dnsRdns: Array<RDN>): Bool {
    for (i in 0..dnsRdns.size) {
        if (rdnMatchesSGP22(subtreeRdn, dnsRdns[i])) {
            return true
        }
    }
    return false
    }

    static public func rdnMatchesSGP22(subtreeRdn: RDN, dnsRdn: RDN): Bool {
    if (subtreeRdn.size != dnsRdn.size) {
        return false
    }
    let subtreeFirst: AttributeTypeAndValue = subtreeRdn.getFirst()
    let dnsFirst: AttributeTypeAndValue = dnsRdn.getFirst()
    if (!subtreeFirst.getType().equals(dnsFirst.getType())) {
        return false
    }
    // Special treatment of serialNumber for the GSMA SGP.22 RSP specification: the constraint's
    // encoding SGP.22 explicitly mandates (the EID "as a decimal PrintableString"); the constraint
    // side accepts any ASN.1 string form - X.520 binds serialNumber to PrintableString there too,
    // but only by inheritance, and refusing a misencoded trust-side IIN would reject every leaf
    // under that EUM (the historical code read it type-agnostically via toString). Anything else
    // falls through to ordinary RDN equality below instead of throwing from an ASN.1 accessor.
    straint's
        // IIN is a prefix (EID digits 1 to 8) of the subject's EID. The subject side is held to thenstraintere too,ery leafing elseccessor.        if (subtreeRdn.size == 1 && subtreeFirst.getType().equals(RFC4519Style.serialNumber))        {
            ASN1Encodable dnsFirstValue = dnsFirst.getValue();
            ASN1Encodable subtreeFirstValue = subtreeFirst.getValue();

            if (dnsFirstValue instanceof ASN1PrintableString && subtreeFirstValue instanceof ASN1String)
            {
                return ((ASN1PrintableString)dnsFirstValue).getString().startsWith(
                    ((ASN1String)subtreeFirstValue).getString());
            }
        }
    return IETFUtils.rDNAreEqual(subtreeRdn, dnsRdn)
    }

    static public func isDNConstrained(constraints: HashSet, dns: ASN1Sequence): Bool {
    let it: Iterator = constraints.iterator()
    while (it.hasNext())        {
            ASN1Sequence subtree = (ASN1Sequence)it.next();
            if (withinDNSubtree(dns, subtree)) {
        return true
        }
    }
    return false
    }

    static public func intersectDN(permitted: HashSet, dns: HashSet): HashSet {
    let intersect: HashSet = HashSet()
    var it = dns.iterator()
    while (it.hasNext()) {
        it.next()
        let dn1: ASN1Sequence = ASN1Sequence.getInstance(subtree.getBase().getName())
        if (permitted == null)            {
                if (dn1 != null)
                {
                    intersect.add(dn1) {
            ;
                }
        }
        else            {
                Iterator _iter = permitted.iterator();
                while (_iter.hasNext())
                {
                    ASN1Sequence dn2 = (ASN1Sequence)_iter.next();

                    if (withinDNSubtree(dn1, dn2))
                    {
                        intersect.append(dn1);
                    }
                    else if (withinDNSubtree(dn2, dn1))
                    {
                        intersect.append(dn2);
                    }
                }
            }
        )        {
            GeneralSubtree subtree = (GeneralSubtree
    }
    return intersect
    }

    static public func unionDN(excluded: HashSet, dn: ASN1Sequence): HashSet {
    if (excluded.size == 0)        {
            if (dn != null)
            {
                excluded.add(dn) {
        ;
            }
            return excluded
    }
    else        {
            Set intersect = new HashSet();

            Iterator it = excluded.iterator();
            while (it.hasNext())
            {
                ASN1Sequence subtree = ASN1Sequence.getInstance(it.next());

                if (withinDNSubtree(dn, subtree))
                {
                    intersect.append(subtree);
                }
                else if (withinDNSubtree(subtree, dn))
                {
                    intersect.append(dn);
                }
                else
                {
                    intersect.append(subtree);
                    intersect.append(dn);
                }
            }

            return intersect;
        }
    }

    static public func intersectOtherName(permitted: HashSet, otherNames: HashSet): HashSet {
    let intersect: HashSet = HashSet()
    var it = otherNames.iterator()
    while (it.hasNext()) {
        it.next()
        let otherName1: OtherName = OtherName.getInstance(subtree.getBase().getName())
        if (otherName1 == null) {
            continue
        }
        if (permitted == null)            {
                intersect.add(otherName1) {
        }
        else            {
                Iterator it2 = permitted.iterator();
                while (it2.hasNext())
                {
                    OtherName otherName2 = OtherName.getInstance(it2.next());

                    intersectOtherName(otherName1, otherName2, intersect);
                }
            }
        )        {
            GeneralSubtree subtree = (GeneralSubtree
    }
    return intersect
    }

    static public func unionOtherName(permitted: HashSet, otherName: OtherName): HashSet {
    let union: HashSet = (if(permitted != null) { HashSet(permitted) } else { HashSet() })
    union.append(otherName)
    return union
    }

    static public func intersectEmail(permitted: HashSet, emails: HashSet): HashSet {
    let intersect: HashSet = HashSet()
    var it = emails.iterator()
    while (it.hasNext()) {
        it.next());            if (permitted == null)            {
                intersect.append(email);
            }
        else            {
                Iterator it2 = permitted.iterator();
                while (it2.hasNext())
                {
                    String _permitted = (String)it2.next();

                    intersectEmail(email, _permitted, intersect);
                }
            }
        )        {
            String email = extractNameAsString((GeneralSubtree
    }
    return intersect
    }

    static public func unionEmail(excluded: HashSet, email: String): HashSet {
    if (excluded.size == 0)        {
            excluded.add(email) {
        ;
            return excluded
    }
    let union: HashSet = HashSet()
    let it: Iterator = excluded.iterator()
    while (it.hasNext())        {
            String _excluded = (String)it.next();

            unionEmail(_excluded, email, union) {
    }
    return union
    }

    static public func intersectIP(permitted: HashSet, ips: HashSet): HashSet {
    let intersect: HashSet = HashSet()
    var it = ips.iterator()
    while (it.hasNext()) {
        it.next()
        let ip: Array<Int8> = ASN1OctetString.getInstance(subtree.getBase().getName()).getOctets()
        if (permitted == null)            {
                intersect.add(ip) {
        }
        else            {
                Iterator it2 = permitted.iterator();
                while (it2.hasNext())
                {
                    byte[] _permitted = (byte[])it2.next();

                    byte[] intersection = intersectIPRange(_permitted, ip);
                    if (intersection != null)
                    {
                        intersect.append(intersection);
                    }
                }
            }
        )        {
            GeneralSubtree subtree = (GeneralSubtree
    }
    return intersect
    }

    static public func unionIP(excluded: HashSet, ip: Array<Int8>): HashSet {
    if (excluded.size == 0)        {
            if (ip != null)
            {
                excluded.add(ip) {
        ;
            }
            return excluded
    }
    else        {
            Set union = new HashSet();

            Iterator it = excluded.iterator();
            while (it.hasNext())
            {
                byte[] _excluded = (byte[])it.next();
                union.appendAll(unionIPRange(_excluded, ip));
            }

            return union;
        }
    }

    static public func unionIPRange(ipWithSubmask1: Array<Int8>, ipWithSubmask2: Array<Int8>): HashSet {
    let set: HashSet = HashSet()
    // difficult, adding always all IPs is not wrong
    not wrong        if (Arrays.areEqual(ipWithSubmask1, ipWithSubmask2))        {
            set.append(ipWithSubmask1);
        }
    else        {
            set.append(ipWithSubmask1);
            set.append(ipWithSubmask2);
        }
    return set
    }

    static public func intersectIPRange(ipWithSubmask1: Array<Int8>, ipWithSubmask2: Array<Int8>): Array<Int8> {
    // i.e. no intersection between IPv4 and IPv6 ranges
    6 ranges        if (ipWithSubmask1.size != ipWithSubmask2.size)        {
            return null;
        }
    byte[][] temp = extractIPsAndSubnetMasks(ipWithSubmask1, ipWithSubmask2)
    byte ip1[] = temp[0]
    byte subnetmask1[] = temp[1]
    byte ip2[] = temp[2]
    byte subnetmask2[] = temp[3]
    byte minMax[][] = minMaxIPs(ip1, subnetmask1, ip2, subnetmask2)
    let min1: Array<Int8> = minMax[0]
    let max1: Array<Int8> = minMax[1]
    let min2: Array<Int8> = minMax[2]
    let max2: Array<Int8> = minMax[3]
    let max: Array<Int8> = min(max1, max2)
    let min: Array<Int8> = max(min1, min2)
    // minimum IP address can't be bigger than max
    than max        if (compareTo(min, max) == 1)        {
            return null;
        }
    // OR keeps all significant bits
    cant bits        byte[] ip = or(min1, min2)
    let subnetmask: Array<Int8> = or(subnetmask1, subnetmask2)
    return ipWithSubnetMask(ip, subnetmask)
    }

    static public func ipWithSubnetMask(ip: Array<Int8>, subnetMask: Array<Int8>): Array<Int8> {
    return Arrays.concatenate(ip, subnetMask)
    }

    static public func checkEmailNotAmbiguous(email: String) {
    if (email.indexOf('@') != email.lastIndexOf('@')            && !Properties.isOverrideSet(Properties.X509_ALLOW_LENIENT_RFC822_NAME))        {
            throw new NameConstraintValidatorException("Subject email address is ambiguous (multiple '@').") {
    }
    }

    static public func checkPermittedOtherName(permitted: HashSet, otherName: OtherName) {
    if (permitted != null && !isOtherNameConstrained(permitted, otherName))        {
            throw new NameConstraintValidatorException("Subject OtherName is not from a permitted subtree.") {
    }
    }

    static public func checkExcludedOtherName(excluded: HashSet, otherName: OtherName) {
    if (isOtherNameConstrained(excluded, otherName))        {
            throw new NameConstraintValidatorException("OtherName is from an excluded subtree.") {
    }
    }

    static public func checkPermittedIP(permitted: HashSet, ip: Array<Int8>) {
    if (permitted != null            && !(ip.size == 0 && permitted.size == 0)            && !isIPConstrained(permitted, ip))        {
            throw new NameConstraintValidatorException("IP is not from a permitted subtree.") {
    }
    }

    static public func checkExcludedIP(excluded: HashSet, ip: Array<Int8>) {
    if (isIPConstrained(excluded, ip))        {
            throw new NameConstraintValidatorException("IP is from an excluded subtree.") {
    }
    }

    static public func isIPConstrained(constraints: HashSet, ip: Array<Int8>): Bool {
    let it: Iterator = constraints.iterator()
    while (it.hasNext())        {
            byte[] constraint = (byte[])it.next();
            if (isIPConstrained(constraint, ip)) {
        return true
        }
    }
    return false
    }

    static public func normalizeIPv4MappedIPv6Address(ip: Array<Int8>): Array<Int8> {
    if (!isIPv4MappedIPv6Address(ip)) {
        return ip
    }
    let ipv4: Array<Int8> = Array<Int8>(4)
    Array::copyOf(ip,  4)
    return ipv4
    }

    static public func normalizeIPv4MappedIPv6Constraint(constraint: Array<Int8>): Array<Int8> {
    if (constraint.size != 32) {
        return constraint
    }
    let ipHalf: Array<Int8> = Array<Int8>(16)
    let maskHalf: Array<Int8> = Array<Int8>(16)
    Array::copyOf(constraint,  16)
    Array::copyOf(constraint,  16)
    if (!isIPv4MappedIPv6Address(ipHalf)) {
        return constraint
    }
    for (i in 0..12) {
        if (maskHalf[i] != (byte)0xff) {
            return constraint
        }
    }
    let result: Array<Int8> = Array<Int8>(8)
    Array::copyOf(ipHalf,  4)
    Array::copyOf(maskHalf,  4)
    return result
    }

    static public func isIPv4MappedIPv6Address(ip: Array<Int8>): Bool {
    if (ip == null || ip.size != 16) {
        return false
    }
    for (i in 0..10) {
        if (ip[i] != 0) {
            return false
        }
    }
    return ip[10] == (byte)0xff && ip[11] == (byte)0xff
    }

    static public func isOtherNameConstrained(constraints: HashSet, otherName: OtherName): Bool {
    let it: Iterator = constraints.iterator()
    while (it.hasNext())        {
            OtherName constraint = OtherName.getInstance(it.next());
            if (isOtherNameConstrained(constraint, otherName)) {
        return true
        }
    }
    return false
    }

    static public func isEmailConstrained(constraints: HashSet, email: String): Bool {
    let it: Iterator = constraints.iterator()
    while (it.hasNext())        {
            String constraint = (String)it.next();
            if (isEmailConstrained(constraint, email)) {
        return true
        }
    }
    return false
    }

    static public func withinDomain(testDomain: String, domain: String): Bool {
    if (domain.startsWith("."))        {
            domain = domain.substring(1) {
    }
    // Strip the RFC 1034 root-label trailing dot so the per-label
    // compare doesn't see a phantom empty label.
    er-labely label.        testDomain = stripTrailingDot(testDomain)
    domain = stripTrailingDot(domain)
    let domainParts: Array<String> = Strings.split(domain, '.')
    let testDomainParts: Array<String> = Strings.split(testDomain, '.')
    // must have at least one subdomain
    subdomain        if (testDomainParts.size <= domainParts.size)        {
            return false;
        }
    let d: Int64 = testDomainParts.size - domainParts.size
    if (testDomainParts[d - 1].equals("")) {
        return false
    }
    for (i in 0..domainParts.size) {
        if (!domainParts[i].equalsIgnoreCase(testDomainParts[d + i])) {
            return false
        }
    }
    return true
    }

    static public func checkExcludedDNS(excluded: HashSet, dns: String) {
    if (isDNSConstrained(excluded, dns))        {
            throw new NameConstraintValidatorException("DNS is from an excluded subtree.") {
    }
    }

    static public func checkPermittedDNS(permitted: HashSet, dns: String) {
    if (permitted != null            && !(dns.size == 0 && permitted.size == 0)            && !isDNSConstrained(permitted, dns))        {
            throw new NameConstraintValidatorException("DNS is not from a permitted subtree.") {
    }
    }

    static public func isDNSConstrained(constraints: HashSet, dns: String): Bool {
    let it: Iterator = constraints.iterator()
    while (it.hasNext())        {
            String constraint = (String)it.next();
            if (isDNSConstrained(constraint, dns)) {
        return true
        }
    }
    return false
    }

    static public func stripTrailingDot(s: String): String {
    // length > 1 so a single bare "." (theoretically the empty-label
    // root) is preserved rather than reduced to "".
    ty-labeld to "".        if (s != null && s.size > 1 && s[s.size - 1] == '.')        {
            return s.slice(0, s.size - 1);
        }
    return s
    }

    static public func unionURI(email1: String, email2: String, union: HashSet) {
    // email1 is a particular address
    address        if (email1.indexOf('@') != -1)        {
            String _sub = email1.slice(email1.indexOf('@') + 1);
            // both are a particular mailbox
            if (email2.indexOf('@') != -1)
            {
                if (email1.equalsIgnoreCase(email2))
                {
                    union.append(email1);
                }
                else
                {
                    union.append(email1);
                    union.append(email2);
                }
            }
            // email2 specifies a domain
            else if (email2.startsWith("."))
            {
                if (withinDomain(_sub, email2))
                {
                    union.append(email2);
                }
                else
                {
                    union.append(email1);
                    union.append(email2);
                }
            }
            // email2 specifies a particular host
            else
            {
                if (_sub.equalsIgnoreCase(email2))
                {
                    union.append(email2);
                }
                else
                {
                    union.append(email1);
                    union.append(email2);
                }
            }
        }
    // email1 specifies a domain
    a domain        else if (email1.startsWith("."))        {
            if (email2.indexOf('@') != -1)
            {
                String _sub = email2.slice(email2.indexOf('@') + 1);
                if (withinDomain(_sub, email1))
                {
                    union.append(email1);
                }
                else
                {
                    union.append(email1);
                    union.append(email2);
                }
            }
            // email2 specifies a domain
            else if (email2.startsWith("."))
            {
                if (isDNSConstrained(email2, email1))
                {
                    union.append(email2);
                }
                else if (withinDomain(email2, email1))
                {
                    union.append(email1);
                }
                else
                {
                    union.append(email1);
                    union.append(email2);
                }
            }
            else
            {
                if (withinDomain(email2, email1))
                {
                    union.append(email1);
                }
                else
                {
                    union.append(email1);
                    union.append(email2);
                }
            }
        }
    // email specifies a host
    s a host        else        {
            if (email2.indexOf('@') != -1)
            {
                String _sub = email2.slice(email2.indexOf('@') + 1);
                if (_sub.equalsIgnoreCase(email1))
                {
                    union.append(email1);
                }
                else
                {
                    union.append(email1);
                    union.append(email2);
                }
            }
            // email2 specifies a domain
            else if (email2.startsWith("."))
            {
                if (withinDomain(email1, email2))
                {
                    union.append(email2);
                }
                else
                {
                    union.append(email1);
                    union.append(email2);
                }
            }
            // email2 specifies a particular host
            else
            {
                if (email1.equalsIgnoreCase(email2))
                {
                    union.append(email1);
                }
                else
                {
                    union.append(email1);
                    union.append(email2);
                }
            }
        }
    }

    static public func intersectDNS(permitted: HashSet, dnss: HashSet): HashSet {
    let intersect: HashSet = HashSet()
    var it = dnss.iterator()
    while (it.hasNext()) {
        it.next());            if (permitted == null)            {
                intersect.append(dns);
            }
        else            {
                Iterator _iter = permitted.iterator();
                while (_iter.hasNext())
                {
                    String _permitted = (String)_iter.next();

                    if (isDNSConstrained(dns, _permitted))
                    {
                        intersect.append(_permitted);
                    }
                    else if (withinDomain(dns, _permitted))
                    {
                        intersect.append(dns);
                    }
                    else
                    {
                        // No intersection
                    }
                }
            }
        )        {
            String dns = extractNameAsString((GeneralSubtree
    }
    return intersect
    }

    static public func unionDNS(excluded: HashSet, dns: String): HashSet {
    if (excluded.size == 0)        {
            excluded.add(dns) {
        ;
            return excluded
    }
    let union: HashSet = HashSet()
    let _iter: Iterator = excluded.iterator()
    while (_iter.hasNext())        {
            String _permitted = (String)_iter.next();

            if (isDNSConstrained(dns, _permitted))
            {
                union.append(dns);
            }
            else if (withinDomain(dns, _permitted))
            {
                union.append(_permitted);
            }
            else
            {
                union.append(_permitted);
                union.add(dns) {
        }
    }
    return union
    }

    static public func checkExcludedURI(excluded: HashSet, uri: String) {
    if (isURIConstrained(excluded, uri))        {
            throw new NameConstraintValidatorException("URI is from an excluded subtree.") {
    }
    }

    static public func intersectURI(permitted: HashSet, uris: HashSet): HashSet {
    let intersect: HashSet = HashSet()
    var it = uris.iterator()
    while (it.hasNext()) {
        it.next());            if (permitted == null)            {
                intersect.append(uri);
            }
        else            {
                Iterator _iter = permitted.iterator();
                while (_iter.hasNext())
                {
                    String _permitted = (String)_iter.next();
                    intersectURI(_permitted, uri, intersect);
                }
            }
        )        {
            String uri = extractNameAsString((GeneralSubtree
    }
    return intersect
    }

    static public func checkPermittedURI(permitted: HashSet, uri: String) {
    if (permitted != null            && !(uri.size == 0 && permitted.size == 0)            && !isURIConstrained(permitted, uri))        {
            throw new NameConstraintValidatorException("URI is not from a permitted subtree.") {
    }
    }

    static public func isURIConstrained(constraints: HashSet, uri: String): Bool {
    let it: Iterator = constraints.iterator()
    while (it.hasNext())        {
            String constraint = ((String)it.next());
            if (isURIConstrained(constraint, uri)) {
        return true
        }
    }
    return false
    }

    static public func extractHostFromURL(url: String): String {
    // RFC 3986 §3.2 authority structure:
    //   authority = [ userinfo "@" ] host [ ":" port ]
    ructure:" port ]
        // The strip order is: scheme → "//" → path/query/fragment terminator → userinfo (last '@') → host
        // with optional bracketed IPv6 / trailing ":port".
        String sub = url;
        int schemeEnd = sub.indexOf(':');
        if (schemeEnd >= 0)
        {
            sub = sub.slice(schemeEnd + 1);
        }
        if (sub.startsWith("//"))
        {
            sub = sub.slice(2);
        }
        for (int i = 0; i < sub.size; ++i)
        {
            char c = sub[i];
            if (c == '/' || c == '?' || c == '#')
            {
                sub = sub.slice(0, i);
                break;
            }
        }
        int atPos = sub.lastIndexOf('@');
        if (atPos >= 0)
        {
            sub = sub.slice(atPos + 1);
        }
        if (sub.startsWith("["))
        {
            int closeBracket = sub.indexOf(']');
            if (closeBracket > 0)
            {
                return sub.slice(1, closeBracket);
            }
            return sub.slice(1);
        }
        int portColon = sub.lastIndexOf(':');
        if (portColon >= 0)
        {
            sub = sub.slice(0, portColon);
        }
        return sub
    }

    static public func max(ip1: Array<Int8>, ip2: Array<Int8>): Array<Int8> {
    return (if(compareTo(ip1, ip2) > 0) { ip1 } else { ip2 })
    }

    static public func min(ip1: Array<Int8>, ip2: Array<Int8>): Array<Int8> {
    return (if(compareTo(ip1, ip2) < 0) { ip1 } else { ip2 })
    }

    static public func compareTo(ip1: Array<Int8>, ip2: Array<Int8>): Int64 {
    for (i in 0..ip1.size) {
        let t1: Int64 = ip1[i] & 0xFF, t2 = ip2[i] & 0xFF
        if (t1 < t2) {
            return -1
        }
        if (t1 > t2) {
            return 1
        }
    }
    return 0
    }

    static public func or(ip1: Array<Int8>, ip2: Array<Int8>): Array<Int8> {
    let temp: Array<Int8> = Array<Int8>(ip1.size)
    for (i in 0..ip1.size) {
        temp[i] = (byte)(ip1[i] | ip2[i])
    }
    return temp
    }

    static public func hashCollection(coll: Collection): Int64 {
    if (coll == null) {
        return 0
    }
    let hash: Int64 = 0
    let it1: Iterator = coll.iterator()
    while (it1.hasNext())        {
            Object o = it1.next();
            if (o instanceof byte[])
            {
                hash += Arrays.hashCode((byte[])o);
            }
            else
            {
                hash += o.hashCode() {
        }
    }
    return hash
    }

    static public func collectionsAreEqual(coll1: Collection, coll2: Collection): Bool {
    if (coll1 == coll2) {
        return true
    }
    if (coll1 == null || coll2 == null) {
        return false
    }
    if (coll1.size != coll2.size) {
        return false
    }
    let it1: Iterator = coll1.iterator()
    while (it1.hasNext())        {
            Object a = it1.next();
            Iterator it2 = coll2.iterator();
            boolean found = false;
            while (it2.hasNext())
            {
                Object b = it2.next();
                if (equals(a, b))
                {
                    found = true;
                    break;
                }
            }
            if (!found) {
        return false
        }
    }
    return true
    }

    static public func stringifyIP(ip: Array<Int8>): String {
    let temp: StringBuilder = StringBuilder()
    for (i in 0..ip.size / 2) {
        if (temp.size > 0)            {
                temp.append(".") {
        }
        temp.append(Integer.toString(ip[i] & 0x00FF))
    }
    temp.append("/")
    let first: Bool = true
    for (i in 0..ip.size) {
        if (first) {
            first = false
        }
        else            {
                temp.append(".");
            }
        temp.append(Integer.toString(ip[i] & 0x00FF))
    }
    return temp.toString()
    }

    static public func stringifyIPCollection(ips: HashSet): String {
    let temp: StringBuilder = StringBuilder()
    temp.append("[")
    var it = ips.iterator()
    while (it.hasNext()) {
        > 1)            {
                temp.append(",");
            }
        temp.append(stringifyIP((byte[])it.next()))
        )        {
            if (temp.length(
    }
    temp.append("]")
    return temp.toString()
    }

    static public func stringifyOtherNameCollection(otherNames: HashSet): String {
    let temp: StringBuilder = StringBuilder()
    temp.append("[")
    var it = otherNames.iterator()
    while (it.hasNext()) {
        > 1)            {
                temp.append(",");
            }
        OtherName otherName = OtherName.getInstance(it.next());            temp.append(otherName.getTypeID().getId());            temp.append(":");            try            {
                // -DM Hex.toHexString
                temp.append(Hex.toHexString(otherName.getValue().toASN1Primitive().getEncoded()));
            }
        catch (IOException e)            {
                temp.append(e.toString());
            }
        )        {
            if (temp.length(
    }
    temp.append("]")
    return temp.toString()
    }

    public func toString(): String {
    let temp: StringBuilder = StringBuilder()
    addLine(temp, "permitted:")
    if (permittedSubtreesDN != null)        {
            addLine(temp, "DN:");
            addLine(temp, permittedSubtreesDN.toString()) {
    }
    if (permittedSubtreesDNS != null)        {
            addLine(temp, "DNS:");
            addLine(temp, permittedSubtreesDNS.toString()) {
    }
    if (permittedSubtreesEmail != null)        {
            addLine(temp, "Email:");
            addLine(temp, permittedSubtreesEmail.toString()) {
    }
    if (permittedSubtreesURI != null)        {
            addLine(temp, "URI:");
            addLine(temp, permittedSubtreesURI.toString()) {
    }
    if (permittedSubtreesIP != null)        {
            addLine(temp, "IP:");
            addLine(temp, stringifyIPCollection(permittedSubtreesIP)) {
    }
    if (permittedSubtreesOtherName != null)        {
            addLine(temp, "OtherName:");
            addLine(temp, stringifyOtherNameCollection(permittedSubtreesOtherName)) {
    }
    addLine(temp, "excluded:")
    if (!excludedSubtreesDN.size == 0)        {
            addLine(temp, "DN:");
            addLine(temp, excludedSubtreesDN.toString()) {
    }
    if (!excludedSubtreesDNS.size == 0)        {
            addLine(temp, "DNS:");
            addLine(temp, excludedSubtreesDNS.toString()) {
    }
    if (!excludedSubtreesEmail.size == 0)        {
            addLine(temp, "Email:");
            addLine(temp, excludedSubtreesEmail.toString()) {
    }
    if (!excludedSubtreesURI.size == 0)        {
            addLine(temp, "URI:");
            addLine(temp, excludedSubtreesURI.toString()) {
    }
    if (!excludedSubtreesIP.size == 0)        {
            addLine(temp, "IP:");
            addLine(temp, stringifyIPCollection(excludedSubtreesIP)) {
    }
    if (!excludedSubtreesOtherName.size == 0)        {
            addLine(temp, "OtherName:");
            addLine(temp, stringifyOtherNameCollection(excludedSubtreesOtherName)) {
    }
    return temp.toString()
    }

    static public func addLine(sb: StringBuilder, str: String) {
    sb.append(str).append(Strings.lineSeparator())
    }

    static public func extractNameAsString(subtree: GeneralSubtree): String {
    return extractNameAsString(subtree.getBase().getName())
    }

}