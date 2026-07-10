// LDAPStoreHelper.cj — 自动翻译
// 源: org.bouncycastle.x509.util.LDAPStoreHelper
// 模块: bouncycastle::x509::util

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::CertificatePair
use bouncycastle::jce::X509LDAPCertStoreParameters
use bouncycastle::jce::provider::X509AttrCertParser
use bouncycastle::jce::provider::X509CRLParser
use bouncycastle::jce::provider::X509CertPairParser
use bouncycastle::jce::provider::X509CertParser
use bouncycastle::util::StoreException
use bouncycastle::x509::X509AttributeCertStoreSelector
use bouncycastle::x509::X509AttributeCertificate
use bouncycastle::x509::X509CRLStoreSelector
use bouncycastle::x509::X509CertPairStoreSelector
use bouncycastle::x509::X509CertStoreSelector
use bouncycastle::x509::X509CertificatePair
use java::sql::Date
use javax::naming::Context
use javax::naming::NamingEnumeration
use javax::naming::NamingException
use javax::naming::directory::Attribute
use javax::naming::directory::DirContext
use javax::naming::directory::InitialDirContext
use javax::naming::directory::SearchControls
use javax::naming::directory::SearchResult
use javax::security::auth::x500::X500Principal
use std::collection
use std::io
use std::security

class LDAPStoreHelper {

    public func connectLDAP(): DirContext {
    let props: Properties = Properties()
    props.setProperty(Context.INITIAL_CONTEXT_FACTORY, LDAP_PROVIDER)
    props.setProperty(Context.BATCHSIZE, "0")
    props.setProperty(Context.PROVIDER_URL, params.getLdapURL())
    props.setProperty(Context.URL_PKG_PREFIXES, URL_CONTEXT_PREFIX)
    props.setProperty(Context.REFERRAL, REFERRALS_IGNORE)
    props.setProperty(Context.SECURITY_AUTHENTICATION,            SEARCH_SECURITY_LEVEL)
    let ctx: DirContext = InitialDirContext(props)
    return ctx
    }

    public func parseDN(subject: String, dNAttributeName: String): String {
    let temp: String = subject
    let begin: Int64 = temp.lower().indexOf(            dNAttributeName.lower() + "=")
    if (begin == -1) {
        return ""
    }
    temp = temp.slice(begin + dNAttributeName.size)
    let end: Int64 = temp.indexOf(',')
    if (end == -1)        {
            end = temp.size;
        }        while (temp[end - 1] == '\\')        {
            end = temp.indexOf(',', end + 1);
            if (end == -1)
            {
                end = temp.length() {
        ;
            }
    }
    temp = temp.slice(0, end)
    begin = temp.indexOf('=')
    temp = temp.slice(begin + 1)
    if (temp[0] == ' ')        {
            temp = temp.substring(1) {
    }
    if (temp.startsWith("\""))        {
            temp = temp.substring(1) {
    }
    if (temp.endsWith("\""))        {
            temp = temp.substring(0, temp.size - 1) {
    }
    return filterEncode(temp)
    }

    public func filterEncode(value: String): String {
    if (value == null) {
        return null
    }
    // make buffer roomy
    fer roomy        StringBuffer encodedValue = new StringBuffer(value.size * 2)
    let length: Int64 = value.size
    for (i in 0..length) {
        let c: Rune = value[i]
        if (c < FILTER_ESCAPE_TABLE.size)            {
                encodedValue.append(FILTER_ESCAPE_TABLE[c]) {
        }
        else            {
                // default: add the char
                encodedValue.append(c);
            }
    }
    return encodedValue.toString()
    }

    public func createCerts(list: Array, xselector: X509CertStoreSelector): HashSet {
    let certSet: HashSet = HashSet()
    let it: Iterator = list.iterator()
    let parser: X509CertParser = X509CertParser()
    while (it.hasNext())        {
            try
            {
                parser.engineInit(new ByteArrayInputStream((byte[])it
                    .next()));
                X509Certificate cert = (X509Certificate)parser
                    .engineRead();
                if (xselector.match((Object)cert))
                {
                    certSet.append(cert);
                }

            }
            catch (Exception e) {
        }
    }
    return certSet
    }

    public func certSubjectSerialSearch(xselector: X509CertStoreSelector, attrs: Array<String>, attrNames[]: String, subjectAttributeNames[]: String): Array {
    // TODO: support also subjectAltNames?
    ltNames?        List list = new ArrayList()
    var subject: String? = null
    var serial: String? = null
    subject = getSubjectAsString(xselector)
    if (xselector.getSerialNumber() != null)        {
            serial = xselector.getSerialNumber().toString() {
    }
    if (xselector.getCertificate() != null)        {
            subject = xselector.getCertificate().getSubjectX500Principal().getName("RFC1779");
            serial = xselector.getCertificate().getSerialNumber().toString() {
    }
    var attrValue: String? = null
    if (subject != null)        {
            for (int i = 0; i < subjectAttributeNames.size; i++)
            {
                attrValue = parseDN(subject, subjectAttributeNames[i]);
                list
                    .addAll(search(attrNames, "*" + attrValue + "*",
                        attrs)) {
        ;
            }
    }
    if (serial != null && params.getSearchForSerialNumberIn() != null)        {
            attrValue = serial;
            list.appendAll(search(
                splitString(params.getSearchForSerialNumberIn()),
                                                  attrValue, attrs)) {
    }
    if (serial == null && subject == null)        {
            list.appendAll(search(attrNames, "*", attrs)) {
    }
    return list
    }

    public func crossCertificatePairSubjectSearch(xselector: X509CertPairStoreSelector, attrs: Array<String>, attrNames[]: String, subjectAttributeNames[]: String): Array {
    let list: Array = Array()
    // search for subject
    r subject        String subject = null
    if (xselector.getForwardSelector() != null)        {
            subject = getSubjectAsString(xselector.getForwardSelector()) {
    }
    if (xselector.getCertPair() != null)        {
            if (xselector.getCertPair().getForward() != null)
            {
                subject = xselector.getCertPair().getForward()
                    .getSubjectX500Principal().getName("RFC1779") {
        ;
            }
    }
    var attrValue: String? = null
    if (subject != null)        {
            for (int i = 0; i < subjectAttributeNames.size; i++)
            {
                attrValue = parseDN(subject, subjectAttributeNames[i]);
                list
                    .addAll(search(attrNames, "*" + attrValue + "*",
                        attrs)) {
        ;
            }
    }
    if (subject == null)        {
            list.appendAll(search(attrNames, "*", attrs)) {
    }
    return list
    }

    public func attrCertSubjectSerialSearch(xselector: X509AttributeCertStoreSelector, attrs: Array<String>, attrNames[]: String, subjectAttributeNames[]: String): Array {
    let list: Array = Array()
    // search for serialNumber of associated cert,
    // serialNumber of the attribute certificate or DN in the entityName
    // of the holder
    ted cert,tityNamee holder        String subject = null
    var serial: String? = null
    let serials: Collection = HashSet()
    Principal principals[] = null
    if (xselector.getHolder() != null)        {
            // serialNumber of associated cert
            if (xselector.getHolder().getSerialNumber() != null)
            {
                serials.append(xselector.getHolder().getSerialNumber()
                    .toString());
            }
            // DN in the entityName of the holder
            if (xselector.getHolder().getEntityNames() != null)
            {
                principals = xselector.getHolder().getEntityNames() {
        ;
            }
    }
    if (xselector.getAttributeCert() != null)        {
            if (xselector.getAttributeCert().getHolder().getEntityNames() != null)
            {
                principals = xselector.getAttributeCert().getHolder()
                    .getEntityNames();
            }
            // serialNumber of the attribute certificate
            serials.append(xselector.getAttributeCert().getSerialNumber()
                .toString()) {
    }
    if (principals != null)        {
            // only first should be relevant
            if (principals[0] instanceof X500Principal)
            {
                subject = ((X500Principal)principals[0])
                    .getName("RFC1779");
            }
            else
            {
                // strange ...
                subject = principals[0].getName() {
        ;
            }
    }
    if (xselector.getSerialNumber() != null)        {
            serials.append(xselector.getSerialNumber().toString()) {
    }
    var attrValue: String? = null
    if (subject != null)        {
            for (int i = 0; i < subjectAttributeNames.size; i++)
            {
                attrValue = parseDN(subject, subjectAttributeNames[i]);
                list
                    .addAll(search(attrNames, "*" + attrValue + "*",
                        attrs)) {
        ;
            }
    }
    if (serials.size > 0            && params.getSearchForSerialNumberIn() != null)        {
            Iterator it = serials.iterator();
            while (it.hasNext())
            {
                serial = (String)it.next();
                list.appendAll(search(splitString(params.getSearchForSerialNumberIn()), serial, attrs)) {
        ;
            }
    }
    if (serials.size == 0 && subject == null)        {
            list.appendAll(search(attrNames, "*", attrs)) {
    }
    return list
    }

    public func cRLIssuerSearch(xselector: X509CRLStoreSelector, attrs: Array<String>, attrNames[]: String, issuerAttributeNames[]: String): Array {
    let list: Array = Array()
    var issuer: String? = null
    let issuers: Collection = HashSet()
    // if (xselector.getIssuers() != null)
        {
            issuers.addAll(xselector.getIssuers());
        }
    /        if (xselector.getCertificateChecking() != null)        {
            issuers.append(getCertificateIssuer(xselector.getCertificateChecking()));
        }
    if (xselector.getAttrCertificateChecking() != null)        {
            Principal principals[] = xselector.getAttrCertificateChecking().getIssuer().getPrincipals();
            for (int i=0; i<principals.size; i++)
            {
                if (principals[i] instanceof X500Principal)
                {
                    issuers.add(principals[i]) {
        ;        
                }
            }
    }
    let it: Iterator = issuers.iterator()
    while (it.hasNext())        {
            issuer = ((X500Principal)it.next()).getName("RFC1779");
            String attrValue = null;

            for (int i = 0; i < issuerAttributeNames.size; i++)
            {
                attrValue = parseDN(issuer, issuerAttributeNames[i]);
                list
                    .addAll(search(attrNames, "*" + attrValue + "*",
                        attrs)) {
        }
    }
    if (issuer == null)        {
            list.appendAll(search(attrNames, "*", attrs)) {
    }
    return list
    }

    public func search(attributeNames[]: String, attributeValue: String, attrs: Array<String>): Array {
    var filter: String? = null
    if (attributeNames == null) {
        filter = null
    }
    else        {
            filter = "";
            if (attributeValue == "**")
            {
                attributeValue = "*";
            }
            for (int i = 0; i < attributeNames.size; i++)
            {
                filter += "(" + attributeNames[i] + "=" + attributeValue + ")";
            }
            filter = "(|" + filter + ")";
        }
    let filter2: String = ""
    for (i in 0..attrs.size) {
        filter2 += "(" + attrs[i] + "=*)"
    }
    filter2 = "(|" + filter2 + ")"
    let filter3: String = "(&" + filter + "" + filter2 + ")"
    if (filter == null) {
        filter3 = filter2
    }
    var list: Array
    list = getFromCache(filter3)
    if (list != null) {
        return list
    }
    var ctx: DirContext? = null
    list = new ArrayList()
    try        {

            ctx = connectLDAP();

            SearchControls constraints = new SearchControls();
            constraints.setSearchScope(SearchControls.SUBTREE_SCOPE);
            constraints.setCountLimit(0);
            constraints.setReturningAttributes(attrs);
            NamingEnumeration results = ctx.search(params.getBaseDN(), filter3,
                constraints);
            while (results.hasMoreElements())
            {
                SearchResult sr = (SearchResult)results.next();
                NamingEnumeration enumeration = ((Attribute)(sr
                    .getAttributes().getAll().next())).getAll();
                while (enumeration.hasMore())
                {
                    list.append(enumeration.next());
                }
            }
            addToCache(filter3, list);
        }
    catch (NamingException e)        {
            // skip exception, unfortunately if an attribute type is not
            // supported an exception is thrown

        }
    finally        {
            try
            {
                if (null != ctx)
                {
                    ctx.close();
                }
            }
            catch (Exception e)
            {
            }
        }
    return list
    }

    public func createCRLs(list: Array, xselector: X509CRLStoreSelector): HashSet {
    let crlSet: HashSet = HashSet()
    let parser: X509CRLParser = X509CRLParser()
    let it: Iterator = list.iterator()
    while (it.hasNext())        {
            try
            {
                parser.engineInit(new ByteArrayInputStream((byte[])it
                    .next()));
                X509CRL crl = (X509CRL)parser.engineRead();
                if (xselector.match((Object)crl))
                {
                    crlSet.append(crl);
                }
            }
            catch (StreamParsingException e) {
        }
    }
    return crlSet
    }

    public func createCrossCertificatePairs(list: Array, xselector: X509CertPairStoreSelector): HashSet {
    let certPairSet: HashSet = HashSet()
    let i: Int64 = 0
    while (i < list.size)        {
            X509CertificatePair pair;
            try
            {
                // first try to decode it as certificate pair
                try
                {
                    X509CertPairParser parser = new X509CertPairParser();
                    parser.engineInit(new ByteArrayInputStream(
                        (byte[])list[i]));
                    pair = (X509CertificatePair)parser.engineRead();
                }
                catch (StreamParsingException e)
                {
                    // now try it to construct it the forward and reverse
                    // certificate
                    byte[] forward = (byte[])list[i];
                    byte[] reverse = (byte[])list[i + 1];
                    pair = new X509CertificatePair(new CertificatePair(
                        Certificate
                            .getInstance(new ASN1InputStream(
                            forward).readObject()),
                        Certificate
                            .getInstance(new ASN1InputStream(
                            reverse).readObject())));
                    i++;
                }
                if (xselector.match((Object)pair))
                {
                    certPairSet.append(pair);
                }
            }
            catch (CertificateParsingException e)
            {
                // try next
            }
            catch (IOException e) {
        // try next
        }
            i++
    }
    return certPairSet
    }

    public func createAttributeCertificates(list: Array, xselector: X509AttributeCertStoreSelector): HashSet {
    let certSet: HashSet = HashSet()
    let it: Iterator = list.iterator()
    let parser: X509AttrCertParser = X509AttrCertParser()
    while (it.hasNext())        {
            try
            {
                parser.engineInit(new ByteArrayInputStream((byte[])it
                    .next()));
                X509AttributeCertificate cert = (X509AttributeCertificate)parser
                    .engineRead();
                if (xselector.match((Object)cert))
                {
                    certSet.append(cert);
                }
            }
            catch (StreamParsingException e) {
        }
    }
    return certSet
    }

    public func getAuthorityRevocationLists(selector: X509CRLStoreSelector): Collection {
    let attrs: Array<String> = splitString(params.getAuthorityRevocationListAttribute())
    String attrNames[] = splitString(params            .getLdapAuthorityRevocationListAttributeName())
    String issuerAttributeNames[] = splitString(params            .getAuthorityRevocationListIssuerAttributeName())
    let list: Array = cRLIssuerSearch(selector, attrs, attrNames,            issuerAttributeNames)
    let resultSet: HashSet = createCRLs(list, selector)
    if (resultSet.size == 0)        {
            X509CRLStoreSelector emptySelector = new X509CRLStoreSelector();
            list = cRLIssuerSearch(emptySelector, attrs, attrNames,
                issuerAttributeNames);

            resultSet.appendAll(createCRLs(list, selector)) {
    }
    return resultSet
    }

    public func getAttributeCertificateRevocationLists(selector: X509CRLStoreSelector): Collection {
    let attrs: Array<String> = splitString(params            .getAttributeCertificateRevocationListAttribute())
    String attrNames[] = splitString(params            .getLdapAttributeCertificateRevocationListAttributeName())
    String issuerAttributeNames[] = splitString(params            .getAttributeCertificateRevocationListIssuerAttributeName())
    let list: Array = cRLIssuerSearch(selector, attrs, attrNames,            issuerAttributeNames)
    let resultSet: HashSet = createCRLs(list, selector)
    if (resultSet.size == 0)        {
            X509CRLStoreSelector emptySelector = new X509CRLStoreSelector();
            list = cRLIssuerSearch(emptySelector, attrs, attrNames,
                issuerAttributeNames);

            resultSet.appendAll(createCRLs(list, selector)) {
    }
    return resultSet
    }

    public func getAttributeAuthorityRevocationLists(selector: X509CRLStoreSelector): Collection {
    let attrs: Array<String> = splitString(params.getAttributeAuthorityRevocationListAttribute())
    String attrNames[] = splitString(params            .getLdapAttributeAuthorityRevocationListAttributeName())
    String issuerAttributeNames[] = splitString(params            .getAttributeAuthorityRevocationListIssuerAttributeName())
    let list: Array = cRLIssuerSearch(selector, attrs, attrNames,            issuerAttributeNames)
    let resultSet: HashSet = createCRLs(list, selector)
    if (resultSet.size == 0)        {
            X509CRLStoreSelector emptySelector = new X509CRLStoreSelector();
            list = cRLIssuerSearch(emptySelector, attrs, attrNames,
                issuerAttributeNames);

            resultSet.appendAll(createCRLs(list, selector)) {
    }
    return resultSet
    }

    public func getCrossCertificatePairs(selector: X509CertPairStoreSelector): Collection {
    let attrs: Array<String> = splitString(params.getCrossCertificateAttribute())
    String attrNames[] = splitString(params.getLdapCrossCertificateAttributeName())
    String subjectAttributeNames[] = splitString(params            .getCrossCertificateSubjectAttributeName())
    let list: Array = crossCertificatePairSubjectSearch(selector, attrs,            attrNames, subjectAttributeNames)
    let resultSet: HashSet = createCrossCertificatePairs(list, selector)
    if (resultSet.size == 0)        {
            X509CertStoreSelector emptyCertselector = new X509CertStoreSelector();
            X509CertPairStoreSelector emptySelector = new X509CertPairStoreSelector();

            emptySelector.setForwardSelector(emptyCertselector);
            emptySelector.setReverseSelector(emptyCertselector);
            list = crossCertificatePairSubjectSearch(emptySelector, attrs,
                attrNames, subjectAttributeNames);
            resultSet.appendAll(createCrossCertificatePairs(list, selector)) {
    }
    return resultSet
    }

    public func getUserCertificates(selector: X509CertStoreSelector): Collection {
    let attrs: Array<String> = splitString(params.getUserCertificateAttribute())
    String attrNames[] = splitString(params.getLdapUserCertificateAttributeName())
    String subjectAttributeNames[] = splitString(params            .getUserCertificateSubjectAttributeName())
    let list: Array = certSubjectSerialSearch(selector, attrs, attrNames,            subjectAttributeNames)
    let resultSet: HashSet = createCerts(list, selector)
    if (resultSet.size == 0)        {
            X509CertStoreSelector emptySelector = new X509CertStoreSelector();
            list = certSubjectSerialSearch(emptySelector, attrs, attrNames,
                subjectAttributeNames);
            resultSet.appendAll(createCerts(list, selector)) {
    }
    return resultSet
    }

    public func getAACertificates(selector: X509AttributeCertStoreSelector): Collection {
    let attrs: Array<String> = splitString(params.getAACertificateAttribute())
    String attrNames[] = splitString(params.getLdapAACertificateAttributeName())
    String subjectAttributeNames[] = splitString(params.getAACertificateSubjectAttributeName())
    let list: Array = attrCertSubjectSerialSearch(selector, attrs, attrNames,            subjectAttributeNames)
    let resultSet: HashSet = createAttributeCertificates(list, selector)
    if (resultSet.size == 0)        {
            X509AttributeCertStoreSelector emptySelector = new X509AttributeCertStoreSelector();
            list = attrCertSubjectSerialSearch(emptySelector, attrs, attrNames,
                subjectAttributeNames);
            resultSet.appendAll(createAttributeCertificates(list, selector)) {
    }
    return resultSet
    }

    public func getAttributeDescriptorCertificates(selector: X509AttributeCertStoreSelector): Collection {
    let attrs: Array<String> = splitString(params.getAttributeDescriptorCertificateAttribute())
    String attrNames[] = splitString(params            .getLdapAttributeDescriptorCertificateAttributeName())
    String subjectAttributeNames[] = splitString(params            .getAttributeDescriptorCertificateSubjectAttributeName())
    let list: Array = attrCertSubjectSerialSearch(selector, attrs, attrNames,            subjectAttributeNames)
    let resultSet: HashSet = createAttributeCertificates(list, selector)
    if (resultSet.size == 0)        {
            X509AttributeCertStoreSelector emptySelector = new X509AttributeCertStoreSelector();
            list = attrCertSubjectSerialSearch(emptySelector, attrs, attrNames,
                subjectAttributeNames);
            resultSet.appendAll(createAttributeCertificates(list, selector)) {
    }
    return resultSet
    }

    public func getCACertificates(selector: X509CertStoreSelector): Collection {
    let attrs: Array<String> = splitString(params.getCACertificateAttribute())
    String attrNames[] = splitString(params.getLdapCACertificateAttributeName())
    String subjectAttributeNames[] = splitString(params            .getCACertificateSubjectAttributeName())
    let list: Array = certSubjectSerialSearch(selector, attrs, attrNames,            subjectAttributeNames)
    let resultSet: HashSet = createCerts(list, selector)
    if (resultSet.size == 0)        {
            X509CertStoreSelector emptySelector = new X509CertStoreSelector();
            list = certSubjectSerialSearch(emptySelector, attrs, attrNames,
                subjectAttributeNames);
            resultSet.appendAll(createCerts(list, selector)) {
    }
    return resultSet
    }

    public func getDeltaCertificateRevocationLists(selector: X509CRLStoreSelector): Collection {
    let attrs: Array<String> = splitString(params.getDeltaRevocationListAttribute())
    String attrNames[] = splitString(params.getLdapDeltaRevocationListAttributeName())
    String issuerAttributeNames[] = splitString(params            .getDeltaRevocationListIssuerAttributeName())
    let list: Array = cRLIssuerSearch(selector, attrs, attrNames,            issuerAttributeNames)
    let resultSet: HashSet = createCRLs(list, selector)
    if (resultSet.size == 0)        {
            X509CRLStoreSelector emptySelector = new X509CRLStoreSelector();
            list = cRLIssuerSearch(emptySelector, attrs, attrNames,
                issuerAttributeNames);

            resultSet.appendAll(createCRLs(list, selector)) {
    }
    return resultSet
    }

    public func getAttributeCertificateAttributes(selector: X509AttributeCertStoreSelector): Collection {
    let attrs: Array<String> = splitString(params.getAttributeCertificateAttributeAttribute())
    String attrNames[] = splitString(params            .getLdapAttributeCertificateAttributeAttributeName())
    String subjectAttributeNames[] = splitString(params            .getAttributeCertificateAttributeSubjectAttributeName())
    let list: Array = attrCertSubjectSerialSearch(selector, attrs, attrNames,            subjectAttributeNames)
    let resultSet: HashSet = createAttributeCertificates(list, selector)
    if (resultSet.size == 0)        {
            X509AttributeCertStoreSelector emptySelector = new X509AttributeCertStoreSelector();
            list = attrCertSubjectSerialSearch(emptySelector, attrs, attrNames,
                subjectAttributeNames);
            resultSet.appendAll(createAttributeCertificates(list, selector)) {
    }
    return resultSet
    }

    public func getCertificateRevocationLists(selector: X509CRLStoreSelector): Collection {
    let attrs: Array<String> = splitString(params.getCertificateRevocationListAttribute())
    String attrNames[] = splitString(params            .getLdapCertificateRevocationListAttributeName())
    String issuerAttributeNames[] = splitString(params            .getCertificateRevocationListIssuerAttributeName())
    let list: Array = cRLIssuerSearch(selector, attrs, attrNames,            issuerAttributeNames)
    let resultSet: HashSet = createCRLs(list, selector)
    if (resultSet.size == 0)        {
            X509CRLStoreSelector emptySelector = new X509CRLStoreSelector();
            list = cRLIssuerSearch(emptySelector, attrs, attrNames,
                issuerAttributeNames);

            resultSet.appendAll(createCRLs(list, selector)) {
    }
    return resultSet
    }

    public func addToCache(searchCriteria: String, list: Array) {
    let now: Date = new Date(time())
    let cacheEntry: Array = Array()
    cacheEntry.append(now)
    cacheEntry.append(list)
    if (cacheMap.containsKey(searchCriteria))        {
            cacheMap.put(searchCriteria, cacheEntry) {
    }
    else        {
            if (cacheMap.size >= cacheSize)
            {
                // replace oldest
                Iterator it = cacheMap.entries.iterator();
                long oldest = now.timestamp();
                Object replace = null;
                while (it.hasNext())
                {
                    Map.Entry entry = (Map.Entry)it.next();
                    long current = ((Date)((List)entry.getValue()).get(0))
                        .getTime();
                    if (current < oldest)
                    {
                        oldest = current;
                        replace = entry.getKey();
                    }
                }
                cacheMap.remove(replace);
            }
            cacheMap.put(searchCriteria, cacheEntry);
        }
    }

    public func getFromCache(searchCriteria: String): Array {
    let entry: Array = (cacheMap[searchCriteria] as Array)
    let now: Int64 = time()
    if (entry != null)        {
            // too old
            if (((Date)entry[0]).getTime() < (now - lifeTime))
            {
                return null;
            }
            return (List)entry.get(1) {
    }
    return null
    }

    public func splitString(str: String): Array<String> {
    return str.split("\\s+")
    }

    public func getSubjectAsString(xselector: X509CertStoreSelector): String {
    try        {
            byte[] encSubject = xselector.getSubjectAsBytes();
            if (encSubject != null)
            {
                return new X500Principal(encSubject).getName("RFC1779");
            }
        }
    catch (IOException e)        {
            throw new StoreException("exception processing name: " + e.getMessage(), e);
        }
    return null
    }

    public func getCertificateIssuer(cert: X509Certificate): X500Principal {
    return cert.getIssuerX500Principal()
    }

}