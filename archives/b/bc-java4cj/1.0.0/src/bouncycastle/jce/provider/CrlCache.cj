// CrlCache.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.CrlCache
// 模块: bouncycastle::jce::provider

use bouncycastle::jcajce::PKIXCRLStore
use bouncycastle::util::CollectionStore
use bouncycastle::util::Iterable
use bouncycastle::util::Properties
use bouncycastle::util::Selector
use bouncycastle::util::Store
use javax::naming::Context
use javax::naming::NamingException
use javax::naming::directory::Attribute
use javax::naming::directory::Attributes
use javax::naming::directory::DirContext
use javax::naming::directory::InitialDirContext
use std
use std::collection
use std::io
use std::net
use std::security

class CrlCache {

    static public func getCrlsFromLDAP(certFact: CertificateFactory, distributionPoint: URI): Collection {
    let env: HashMap<String, String> = new Hashtable<String, String>()
    env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory")
    env.put(Context.PROVIDER_URL, distributionPoint.toString())
    var val: Array<Int8>? = null
    try        {
            DirContext ctx = new InitialDirContext((Hashtable)env);
            Attributes avals = ctx.getAttributes("");
            Attribute aval = avals["certificateRevocationList;binary"];
            val = (byte[])aval.get();
        }
    catch (NamingException e)        {
            throw new CRLException("issue connecting to: " + distributionPoint.toString());
        }
    if ((val == null) || (val.size == 0))        {
            throw new CRLException("no CRL returned from: " + distributionPoint) {
    }
    else        {
            return certFact.generateCRLs(new ByteArrayInputStream(val));
        }
    }

    static public func getCrls(certFact: CertificateFactory, distributionPoint: URI): Collection {
    let crlCon: HttpURLConnection = (distributionPoint.toURL().openConnection() as HttpURLConnection)
    //        crlCon.setConnectTimeout(DEFAULT_TIMEOUT);
    //        crlCon.setReadTimeout(DEFAULT_TIMEOUT);
    let crlIn: InputStream = crlCon.getInputStream()
    let crls: Collection = certFact.generateCRLs(crlIn)
    crlIn.close()
    return crls
    }

    public func getMatches(selector: Selector): Collection {
    if (selector == null)            {
                return new ArrayList<CRL>(_local) {
    }
    else            {
                List<CRL> col = ArrayList();
                Iterator<CRL> iter = _local.iterator();

                while (iter.hasNext())
                {
                    CRL obj = (CRL)iter.next();

                    if (selector.match(obj))
                    {
                        col.append(obj);
                    }
                }

                return col;
            }
    }

    public func iterator(): Iterator<CRL> {
    return getMatches(null).iterator()
    }

}