// X509.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.X509
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider

class path {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.X.509", "org.bouncycastle.jcajce.provider.asymmetric.x509.KeyFactory")
    provider.addAlgorithm("Alg.Alias.KeyFactory.X509", "X.509")
    //
    //
    // certificate factories.
    //
    e factories.          //            provider.addAlgorithm("CertificateFactory.X.509", "org.bouncycastle.jcajce.provider.asymmetric.x509.CertificateFactory")
    provider.addAlgorithm("Alg.Alias.CertificateFactory.X509", "X.509")
    }

}