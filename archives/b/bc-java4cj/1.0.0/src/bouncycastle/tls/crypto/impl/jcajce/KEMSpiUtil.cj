// KEMSpiUtil.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.KEMSpiUtil
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::jcajce::SecretKeyWithEncapsulation
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use javax::crypto::DecapsulateException
use javax::crypto::KEM
use javax::crypto::SecretKey
use std::security

class KEMSpiUtil {

    static public func createKEM(helper: JcaJceHelper, kemName: String): KEM {
    if (helper instanceof NamedJcaJceHelper withName)        {
            return KEM.getInstance(kemName, withName.getProviderName()) {
    }
    else if (helper instanceof ProviderJcaJceHelper withProvider)        {
            return KEM.getInstance(kemName, withProvider.getProvider());
        }
    else        {
            return KEM.getInstance(kemName);
        }
    }

    static public func getNamedParameterSpec(kemName: String): AlgorithmParameterSpec {
    // TODO ML-KEM NamedParameterSpec instances available since 24
    since 24        return new NamedParameterSpec(kemName)
    }

}