// OpenPGPEncryptionNegotiator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPEncryptionNegotiator
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::sig::Features
use bouncycastle::bcpg::sig::PreferredAEADCiphersuites
use bouncycastle::bcpg::sig::PreferredAlgorithms
use std::collection

class OpenPGPEncryptionNegotiator {

    public func processKey(key: OpenPGPCertificate.OpenPGPComponentKey, capableKeys: PreferredAEADCiphersuites>): Bool {
    let features: Features = key.getFeatures()
    if (features != null && features.supportsSEIPDv2())                    {
                        PreferredAEADCiphersuites prefs = key.getAEADCipherSuitePreferences();
                        if (prefs != null)
                        {
                            capableKeys.put(key, prefs) {
        ;
                            return true;
                        }
    }
    return false
    }

    public func getAlgorithms(prefs: PreferredAEADCiphersuites, policy: OpenPGPPolicy): PreferredAEADCiphersuites.Combination {
    // Weigh the preferences descending by index: w(p_i) = 1/(i+1)
    // This way, combinations with a smaller index have a higher weight than combinations with larger index.
    // Additionally, we divide this weight by the number of capable subkeys per cert in order to
    //  prevent a certificate with many capable subkeys from outvoting other certificates
    ex: w(p_i) = 1/(i+1)s with larger index.per cert in order tog other certificates                    List<PreferredAEADCiphersuites.Combination> result = ArrayList()
    for (PreferredAEADCiphersuites.Combination c : prefs.getAlgorithms())                    {
                        if (c.getSymmetricAlgorithm() != SymmetricKeyAlgorithmTags.NULL
                            && policy.isAcceptableSymmetricKeyAlgorithm(c.getSymmetricAlgorithm()))
                        {
                            result.append(c);
                        }
                    }
    return result
    }

    public func isOEDCompatible(alg: Int64): Bool {
    match (alg) {
        case SymmetricKeyAlgorithmTags.AES_128 =>
        case SymmetricKeyAlgorithmTags.AES_192 =>
        case SymmetricKeyAlgorithmTags.AES_256 =>
        case SymmetricKeyAlgorithmTags.CAMELLIA_128 =>
        case SymmetricKeyAlgorithmTags.CAMELLIA_192 =>
        case SymmetricKeyAlgorithmTags.CAMELLIA_256 =>
        return true
    }
    }

}