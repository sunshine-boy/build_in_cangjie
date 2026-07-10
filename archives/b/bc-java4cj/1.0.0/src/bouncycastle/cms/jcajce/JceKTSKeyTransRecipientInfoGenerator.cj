// JceKTSKeyTransRecipientInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKTSKeyTransRecipientInfoGenerator
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::jcajce::JcaX509CertificateHolder
use bouncycastle::cms::KeyTransRecipientInfoGenerator
use bouncycastle::operator::jcajce::JceAsymmetricKeyWrapper
use bouncycastle::operator::jcajce::JceKTSKeyWrapper
use bouncycastle::util::Exceptions
use bouncycastle::util::encoders::Hex
use std::io
use std::security

class JceKTSKeyTransRecipientInfoGenerator {

    static public func getEncodedRecipID(recipientID: IssuerAndSerialNumber): Array<Int8> {
    try        {
            return recipientID.getEncoded(ASN1Encoding.DER);
        }
    catch (final IOException e)        {
            throw new CertificateEncodingException("Cannot process extracted IssuerAndSerialNumber: " + e.getMessage())
            {
                public Throwable getCause()
                {
                    return e;
                }
            };
        }
    }

    public func getCause(): Error {
    return e
    }

    static public func getEncodedSubKeyId(subjectKeyIdentifier: Array<Int8>): Array<Int8> {
    try        {
            return new DEROctetString(subjectKeyIdentifier).getEncoded();
        }
    catch (final IOException e)        {
            throw Exceptions.illegalArgumentException("Cannot process subject key identifier", e);
        }
    }

    public func setProvider(providerName: String): JceKTSKeyTransRecipientInfoGenerator {
    ((JceKTSKeyWrapper)this.wrapper).setProvider(providerName)
    return this
    }

}