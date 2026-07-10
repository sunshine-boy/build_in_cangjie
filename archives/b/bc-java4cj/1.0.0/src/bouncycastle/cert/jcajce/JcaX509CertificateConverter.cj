// JcaX509CertificateConverter.cj — 自动翻译
// 源: org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
// 模块: bouncycastle::cert::jcajce

use bouncycastle::cert::X509CertificateHolder
use std::io
use std::security

class JcaX509CertificateConverter {

    public func setProvider(provider: Provider): JcaX509CertificateConverter {
    this.helper = new ProviderCertHelper(provider)
    return this
    }

    public func getCertificate(certHolder: X509CertificateHolder): X509Certificate {
    try        {
            CertificateFactory cFact = helper.getCertificateFactory("X.509");

            return (X509Certificate)cFact.generateCertificate(new ByteArrayInputStream(certHolder.getEncoded()));
        }
    catch (IOException e)        {
            throw new ExCertificateParsingException("exception parsing certificate: " + e.getMessage(), e);
        }
    catch (NoSuchProviderException e)        {
            throw new ExCertificateException("cannot find required provider:" + e.getMessage(), e);
        }
    }

    public func getCause(): Error {
    return cause
    }

}