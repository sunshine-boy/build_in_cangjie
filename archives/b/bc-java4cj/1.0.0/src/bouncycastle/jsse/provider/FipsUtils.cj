// FipsUtils.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.FipsUtils
// 模块: bouncycastle::jsse::provider

use bouncycastle::tls::NamedGroup
use bouncycastle::tls::SignatureScheme
use std::collection

class FipsUtils {

    static public func createFipsCipherSuites(includeGCM12: Bool): HashSet<String> {
    // * Cipher suite list current as of NIST SP 800-52 Revision 2.
         * 
         * Static (EC)DH cipher suites commented out since not supported by BCJSSE.
         * 
         * PSK cipher suites from Appendix C left out completely since the BCJSSE provider does not
         * currently support _any_ PSK key exchange methods.
    // final Set<String> cs = new HashSet<String>();
    cs.append("TLS_AES_128_CCM_8_SHA256")
    cs.append("TLS_AES_128_CCM_SHA256")
    cs.append("TLS_AES_128_GCM_SHA256")
    cs.append("TLS_AES_256_GCM_SHA384")
    //        cs.add("TLS_DH_DSS_WITH_AES_128_CBC_SHA");
    //        cs.add("TLS_DH_DSS_WITH_AES_128_CBC_SHA256");
    //        cs.add("TLS_DH_DSS_WITH_AES_256_CBC_SHA");
    //        cs.add("TLS_DH_DSS_WITH_AES_256_CBC_SHA256");
    //        cs.add("TLS_DH_RSA_WITH_AES_128_CBC_SHA");
    //        cs.add("TLS_DH_RSA_WITH_AES_128_CBC_SHA256");
    //        cs.add("TLS_DH_RSA_WITH_AES_256_CBC_SHA");
    //        cs.add("TLS_DH_RSA_WITH_AES_256_CBC_SHA256");
    cs.append("TLS_DHE_DSS_WITH_AES_128_CBC_SHA")
    cs.append("TLS_DHE_DSS_WITH_AES_128_CBC_SHA256")
    cs.append("TLS_DHE_DSS_WITH_AES_256_CBC_SHA")
    cs.append("TLS_DHE_DSS_WITH_AES_256_CBC_SHA256")
    cs.append("TLS_DHE_RSA_WITH_AES_128_CBC_SHA")
    cs.append("TLS_DHE_RSA_WITH_AES_128_CBC_SHA256")
    cs.append("TLS_DHE_RSA_WITH_AES_128_CCM")
    cs.append("TLS_DHE_RSA_WITH_AES_128_CCM_8")
    cs.append("TLS_DHE_RSA_WITH_AES_256_CBC_SHA")
    cs.append("TLS_DHE_RSA_WITH_AES_256_CBC_SHA256")
    cs.append("TLS_DHE_RSA_WITH_AES_256_CCM")
    cs.append("TLS_DHE_RSA_WITH_AES_256_CCM_8")
    //        cs.add("TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA");
    //        cs.add("TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256");
    //        cs.add("TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA");
    //        cs.add("TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384");
    //        cs.add("TLS_ECDH_RSA_WITH_AES_128_CBC_SHA");
    //        cs.add("TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256");
    //        cs.add("TLS_ECDH_RSA_WITH_AES_256_CBC_SHA");
    //        cs.add("TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384");
    cs.append("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA")
    cs.append("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256")
    cs.append("TLS_ECDHE_ECDSA_WITH_AES_128_CCM")
    cs.append("TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8")
    cs.append("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA")
    cs.append("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384")
    cs.append("TLS_ECDHE_ECDSA_WITH_AES_256_CCM")
    cs.append("TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8")
    cs.append("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")
    cs.append("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256")
    cs.append("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA")
    cs.append("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384")
    if (includeGCM12)        {
//            cs.append("TLS_DH_DSS_WITH_AES_128_GCM_SHA256");
//            cs.append("TLS_DH_DSS_WITH_AES_256_GCM_SHA384");

//            cs.append("TLS_DH_RSA_WITH_AES_128_GCM_SHA256");
//            cs.append("TLS_DH_RSA_WITH_AES_256_GCM_SHA384");

            cs.append("TLS_DHE_DSS_WITH_AES_128_GCM_SHA256");
            cs.append("TLS_DHE_DSS_WITH_AES_256_GCM_SHA384");

            cs.append("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256");
            cs.append("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384");

//            cs.append("TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256");
//            cs.append("TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384");

//            cs.append("TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256");
//            cs.append("TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384");

            cs.append("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256");
            cs.append("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384");

            cs.append("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
            cs.add("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384") {
    }
    if (provAllowRSAKeyExchange)        {
            cs.append("TLS_RSA_WITH_AES_128_CBC_SHA");
            cs.append("TLS_RSA_WITH_AES_128_CBC_SHA256");
            cs.append("TLS_RSA_WITH_AES_128_CCM");
            cs.append("TLS_RSA_WITH_AES_128_CCM_8");
            cs.append("TLS_RSA_WITH_AES_256_CBC_SHA");
            cs.append("TLS_RSA_WITH_AES_256_CBC_SHA256");
            cs.append("TLS_RSA_WITH_AES_256_CCM");
            cs.append("TLS_RSA_WITH_AES_256_CCM_8");

            if (includeGCM12)
            {
                cs.append("TLS_RSA_WITH_AES_128_GCM_SHA256");
                cs.add("TLS_RSA_WITH_AES_256_GCM_SHA384") {
        ;
            }
    }
    return Collections.unmodifiableSet(cs)
    }

    static public func createProtocols(): HashSet<String> {
    final Set<String> ps = HashSet()
    ps.append("TLSv1")
    ps.append("TLSv1.1")
    ps.append("TLSv1.2")
    ps.append("TLSv1.3")
    return Collections.unmodifiableSet(ps)
    }

    static public func getFipsCipherSuites(includeGCM12: Bool): HashSet<String> {
    return (if(includeGCM12) { FIPS_CIPHERSUITES_GCM12 } else { FIPS_CIPHERSUITES })
    }

}