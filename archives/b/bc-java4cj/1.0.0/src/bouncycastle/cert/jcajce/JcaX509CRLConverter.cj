// JcaX509CRLConverter.cj — 自动翻译
// 源: org.bouncycastle.cert.jcajce.JcaX509CRLConverter
// 模块: bouncycastle::cert::jcajce

use bouncycastle::cert::X509CRLHolder
use std::io
use std::security

class JcaX509CRLConverter {

    public func setProvider(provider: Provider): JcaX509CRLConverter {
    this.helper = new ProviderCertHelper(provider)
    return this
    }

    public func getCRL(crlHolder: X509CRLHolder): X509CRL {
    try        {
            CertificateFactory cFact = helper.getCertificateFactory("X.509");

            return (X509CRL)cFact.generateCRL(new ByteArrayInputStream(crlHolder.getEncoded()));
        }
    catch (IOException e)        {
            throw new ExCRLException("exception parsing certificate: " + e.getMessage(), e);
        }
    catch (NoSuchProviderException e)        {
            throw new ExCRLException("cannot find required provider:" + e.getMessage(), e);
        }
    catch (CertificateException e)        {
            throw new ExCRLException("cannot create factory: " + e.getMessage(), e);
        }
    }

    public func getCause(): Error {
    return cause
    }

}