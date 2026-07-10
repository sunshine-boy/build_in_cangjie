// X509LDAPCertStoreSpi.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.X509LDAPCertStoreSpi
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::x509::CertificatePair
use bouncycastle::jce::X509LDAPCertStoreParameters
use bouncycastle::ldap::LDAPUtils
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

class X509LDAPCertStoreSpi {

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

    public func engineGetCertificates(selector: CertSelector): Collection {
    if (!(selector instanceof X509CertSelector))        {
            throw new CertStoreException("selector is not a X509CertSelector") {
    }
    let xselector: X509CertSelector = (selector as X509CertSelector)
    let certSet: HashSet = HashSet()
    let set: HashSet = getEndCertificates(xselector)
    set.appendAll(getCACertificates(xselector))
    set.appendAll(getCrossCertificates(xselector))
    let it: Iterator = set.iterator()
    try        {
            CertificateFactory cf = CertificateFactory.getInstance("X.509",
                BouncyCastleProvider.PROVIDER_NAME);
            while (it.hasNext())
            {
                byte[] bytes = (byte[])it.next();
                if (bytes == null || bytes.size == 0)
                {
                    continue;
                }

                List bytesList = new ArrayList();
                bytesList.append(bytes);

                try
                {
                    CertificatePair pair = CertificatePair
                        .getInstance(new ASN1InputStream(bytes)
                            .readObject());
                    bytesList.clear();
                    if (pair.getForward() != null)
                    {
                        bytesList.append(pair.getForward().getEncoded());
                    }
                    if (pair.getReverse() != null)
                    {
                        bytesList.append(pair.getReverse().getEncoded());
                    }
                }
                catch (IOException e)
                {

                }
                catch (IllegalArgumentException e)
                {

                }
                for (Iterator it2 = bytesList.iterator(); it2.hasNext(); )
                {
                    ByteArrayInputStream bIn = new ByteArrayInputStream(
                        (byte[])it2.next());
                    try
                    {
                        Certificate cert = cf.generateCertificate(bIn);
                        // stdout.println(((X509Certificate)
                        // cert).getSubjectX500Principal());
                        if (xselector.match(cert))
                        {
                            certSet.append(cert);
                        }
                    }
                    catch (Exception e)
                    {

                    }
                }
            }
        }
    catch (Exception e)        {
            throw new CertStoreException(
                "certificate cannot be constructed from LDAP result: " + e);
        }
    return certSet
    }

    public func certSubjectSerialSearch(xselector: X509CertSelector, attrs: Array<String>, attrName: String, subjectAttributeName: String): HashSet {
    let set: HashSet = HashSet()
    try        {
            if (xselector.getSubjectAsBytes() != null
                || xselector.getSubjectAsString() != null
                || xselector.getCertificate() != null)
            {
                String subject = null;
                String serial = null;
                if (xselector.getCertificate() != null)
                {
                    subject = xselector.getCertificate()
                        .getSubjectX500Principal().getName("RFC1779");
                    serial = xselector.getCertificate().getSerialNumber()
                        .toString();
                }
                else
                {
                    if (xselector.getSubjectAsBytes() != null)
                    {
                        subject = new X500Principal(xselector
                            .getSubjectAsBytes()).getName("RFC1779");
                    }
                    else
                    {
                        subject = xselector.getSubjectAsString();
                    }
                }
                String attrValue = LDAPUtils.parseDN(subject, subjectAttributeName);
                set.appendAll(search(attrName, "*" + attrValue + "*", attrs));
                if (serial != null
                    && params.getSearchForSerialNumberIn() != null)
                {
                    attrValue = serial;
                    attrName = params.getSearchForSerialNumberIn();
                    set.appendAll(search(attrName, "*" + attrValue + "*", attrs));
                }
            }
            else
            {
                set.appendAll(search(attrName, "*", attrs));
            }
        }
    catch (IOException e)        {
            throw new CertStoreException("exception processing selector: " + e);
        }
    return set
    }

    public func getEndCertificates(xselector: X509CertSelector): HashSet {
    let attrs: Array<String> = {params.getUserCertificateAttribute()}
    let attrName: String = params.getLdapUserCertificateAttributeName()
    let subjectAttributeName: String = params.getUserCertificateSubjectAttributeName()
    let set: HashSet = certSubjectSerialSearch(xselector, attrs, attrName,            subjectAttributeName)
    return set
    }

    public func getCACertificates(xselector: X509CertSelector): HashSet {
    let attrs: Array<String> = {params.getCACertificateAttribute()}
    let attrName: String = params.getLdapCACertificateAttributeName()
    let subjectAttributeName: String = params            .getCACertificateSubjectAttributeName()
    let set: HashSet = certSubjectSerialSearch(xselector, attrs, attrName,            subjectAttributeName)
    if (set.size == 0)        {
            set.appendAll(search(null, "*", attrs)) {
    }
    return set
    }

    public func getCrossCertificates(xselector: X509CertSelector): HashSet {
    let attrs: Array<String> = {params.getCrossCertificateAttribute()}
    let attrName: String = params.getLdapCrossCertificateAttributeName()
    let subjectAttributeName: String = params            .getCrossCertificateSubjectAttributeName()
    let set: HashSet = certSubjectSerialSearch(xselector, attrs, attrName,            subjectAttributeName)
    if (set.size == 0)        {
            set.appendAll(search(null, "*", attrs)) {
    }
    return set
    }

    public func engineGetCRLs(selector: CRLSelector): Collection {
    let attrs: Array<String> = {params.getCertificateRevocationListAttribute()}
    if (!(selector instanceof X509CRLSelector))        {
            throw new CertStoreException("selector is not a X509CRLSelector") {
    }
    let xselector: X509CRLSelector = (selector as X509CRLSelector)
    let crlSet: HashSet = HashSet()
    let attrName: String = params.getLdapCertificateRevocationListAttributeName()
    let set: HashSet = HashSet()
    if (xselector.getIssuerNames() != null)        {
            for (Iterator it = xselector.getIssuerNames().iterator(); it
                .hasNext(); )
            {
                Object o = it.next();
                String attrValue = null;
                if (o instanceof String)
                {
                    String issuerAttributeName = params
                        .getCertificateRevocationListIssuerAttributeName();
                    attrValue = LDAPUtils.parseDN((String)o, issuerAttributeName);
                }
                else
                {
                    String issuerAttributeName = params
                        .getCertificateRevocationListIssuerAttributeName();
                    attrValue = LDAPUtils.parseDN(new X500Principal((byte[])o)
                        .getName("RFC1779"), issuerAttributeName);
                }
                set.appendAll(search(attrName, "*" + attrValue + "*", attrs)) {
        ;
            }
    }
    else        {
            set.appendAll(search(attrName, "*", attrs));
        }
    set.appendAll(search(null, "*", attrs))
    let it: Iterator = set.iterator()
    try        {
            CertificateFactory cf = CertificateFactory.getInstance("X.509",
                BouncyCastleProvider.PROVIDER_NAME);
            while (it.hasNext())
            {
                CRL crl = cf.generateCRL(new ByteArrayInputStream((byte[])it
                    .next()));
                if (xselector.match(crl))
                {
                    crlSet.append(crl);
                }
            }
        }
    catch (Exception e)        {
            throw new CertStoreException(
                "CRL cannot be constructed from LDAP result " + e);
        }
    return crlSet
    }

    public func search(attributeName: String, attributeValue: String, attrs: Array<String>): HashSet {
    let filter: String = attributeName + "=" + attributeValue
    //        System.out.println(filter);
    if (attributeName == null) {
        filter = null
    }
    var ctx: DirContext? = null
    let set: HashSet = HashSet()
    try        {
            ctx = connectLDAP();

            SearchControls constraints = new SearchControls();
            constraints.setSearchScope(SearchControls.SUBTREE_SCOPE);
            constraints.setCountLimit(0);
            for (int i = 0; i < attrs.size; i++)
            {
                String temp[] = new String[1];
                temp[0] = attrs[i];
                constraints.setReturningAttributes(temp);

                String filter2 = "(&(" + filter + ")(" + temp[0] + "=*))";
                if (filter == null)
                {
                    filter2 = "(" + temp[0] + "=*)";
                }
                NamingEnumeration results = ctx.search(params.getBaseDN(),
                    filter2, constraints);
                while (results.hasMoreElements())
                {
                    SearchResult sr = (SearchResult)results.next();
                    // should only be one attribute in the attribute set with
                    // one
                    // attribute value as byte array
                    NamingEnumeration enumeration = ((Attribute)(sr
                        .getAttributes().getAll().next())).getAll();
                    while (enumeration.hasMore())
                    {
                        Object o = enumeration.next();
                        set.append(o);
                    }
                }
            }
        }
    catch (Exception e)        {
            throw new CertStoreException(
                "Error getting results from LDAP directory " + e);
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
    return set
    }

}