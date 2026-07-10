// ProviderCertHelper.cj — 自动翻译
// 源: org.bouncycastle.cert.jcajce.ProviderCertHelper
// 模块: bouncycastle::cert::jcajce

use std::security

class ProviderCertHelper {

    public func createCertificateFactory(type: String): CertificateFactory {
    try        {
        return CertificateFactory.getInstance(type, provider.name);
        }
    catch (NoSuchProviderException e)        {
            throw new CertificateException(e.toString());
        }
    }

}