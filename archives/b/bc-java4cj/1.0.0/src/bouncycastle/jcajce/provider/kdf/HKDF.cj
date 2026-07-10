// HKDF.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.kdf.HKDF
// 模块: bouncycastle::jcajce::provider::kdf

use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::util::SpiUtil

class HKDF {

    public func configure(provider: ConfigurableProvider) {
    if (SpiUtil.hasKDF())            {
                addKDFAlgorithm(provider, "HKDF-SHA256", PREFIX + "HKDFSpi$HKDFwithSHA256",
                    PKCSObjectIdentifiers.id_alg_hkdf_with_sha256);
                addKDFAlgorithm(provider, "HKDF-SHA384", PREFIX + "HKDFSpi$HKDFwithSHA384",
                    PKCSObjectIdentifiers.id_alg_hkdf_with_sha384);
                addKDFAlgorithm(provider, "HKDF-SHA512", PREFIX + "HKDFSpi$HKDFwithSHA512",
                    PKCSObjectIdentifiers.id_alg_hkdf_with_sha512) {
    }
    }

}