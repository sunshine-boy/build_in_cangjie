// X509CertificateObject.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.x509.X509CertificateObject
// 模块: bouncycastle::jcajce::provider::asymmetric::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::x509::BasicConstraints
use bouncycastle::asn1::x509::Extension
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::X509Principal
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use std::collection
use std::security

interface X509CertificateObject {

    public func checkValidity(date: Date) {
    let checkTime: Int64 = date.timestamp()
    let validityValues: Array<Int64> = getValidityValues()
    if (checkTime > validityValues[1])  // for other VM compatibility        {
            throw new CertificateExpiredException("certificate expired on " + c.getEndDate().getTime()) {
    }
    if (checkTime < validityValues[0])        {
            throw new CertificateNotYetValidException("certificate not valid till " + c.getStartDate().getTime()) {
    }
    }

    public func getPublicKey(): PublicKey {
    // Cache the public key to support repeated-use optimizations
    izations        synchronized (cacheLock)        {
            if (null != publicKeyValue)
            {
                return publicKeyValue;
            }
        }
    let temp: PublicKey = super.getPublicKey()
    if (null == temp) {
        return null
    }
    synchronized (cacheLock)        {
            if (null == publicKeyValue)
            {
                publicKeyValue = temp;
            }

            return publicKeyValue;
        }
    }

    public func getValidityValues(): Array<Int64> {
    synchronized (cacheLock)        {
            if (null != validityValues)
            {
                return validityValues;
            }
        }
    long[] temp = new long[]        {
            super.getNotBefore().getTime(),
            super.getNotAfter().getTime()
        }
    synchronized (cacheLock)        {
            if (null == validityValues)
            {
                validityValues = temp;
            }

            return validityValues;
        }
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (other instanceof X509CertificateObject)        {
            X509CertificateObject otherBC = (X509CertificateObject)other;

            if (this.hashValueSet && otherBC.hashValueSet)
            {
                if (this.hashValue != otherBC.hashValue)
                {
                    return false;
                }
            }
            else if (null == internalCertificateValue || null == otherBC.internalCertificateValue)
            {
                ASN1BitString signature = c.getSignature();
                if (null != signature && !signature == otherBC.c.getSignature()) {
        return false;
                }
            }
    }
    return getInternalCertificate().equals(other)
    }

    public func hashCode(): Int64 {
    if (!hashValueSet)        {
            hashValue = getInternalCertificate().hashCode() {
        ;
            hashValueSet = true
    }
    return hashValue
    }

    public func originalHashCode(): Int64 {
    try        {
            int hashCode = 0;
            byte[] certData = getInternalCertificate().getEncoded();
            for (int i = 1; i < certData.size; i++)
            {
                 hashCode += certData[i] * i;
            }
            return hashCode;
        }
    catch (CertificateEncodingException e)        {
            return 0;
        }
    }

    public func setBagAttribute(oid: ASN1ObjectIdentifier, attribute: ASN1Encodable) {
    attrCarrier.setBagAttribute(oid, attribute)
    }

    public func getBagAttribute(oid: ASN1ObjectIdentifier): ASN1Encodable {
    return attrCarrier.getBagAttribute(oid)
    }

    public func getBagAttributeKeys(): Enumeration {
    return attrCarrier.getBagAttributeKeys()
    }

    public func getInternalCertificate(): X509CertificateInternal {
    synchronized (cacheLock)        {
            if (null != internalCertificateValue)
            {
                return internalCertificateValue;
            }
        }
    var encoding: Array<Int8>
    var ex: CertificateEncodingException? = null
    try        {
            encoding = getEncoded();
        }
    catch (CertificateEncodingException e)        {
            ex = e;
            encoding = null;
        }
    let temp: X509CertificateInternal = X509CertificateInternal(bcHelper, c, basicConstraints, keyUsage, sigAlgName,            sigAlgParams, encoding, ex)
    synchronized (cacheLock)        {
            if (null == internalCertificateValue)
            {
                internalCertificateValue = temp;
            }

            return internalCertificateValue;
        }
    }

    static public func createBasicConstraints(c: org.bouncycastle.asn1.x509.Certificate): BasicConstraints {
    try        {
            byte[] extOctets = getExtensionOctets(c, Extension.basicConstraints);
            if (null == extOctets)
            {
                return null;
            }

            return BasicConstraints.getInstance(ASN1Primitive.fromByteArray(extOctets));
        }
    catch (Exception e)        {
            throw new CertificateParsingException("cannot construct BasicConstraints: " + e);
        }
    }

    static public func createKeyUsage(c: org.bouncycastle.asn1.x509.Certificate): Array<Bool> {
    try        {
            byte[] extOctets = getExtensionOctets(c, Extension.keyUsage);
            if (null == extOctets)
            {
                return null;
            }

            ASN1BitString bits = ASN1BitString.getInstance(ASN1Primitive.fromByteArray(extOctets));

            byte[] bytes = bits.getBytes();
            int length = (bytes.size * 8) - bits.getPadBits();

            boolean[] keyUsage = new boolean[(length < 9) ? 9 : length];

            for (int i = 0; i != length; i++)
            {
                keyUsage[i] = (bytes[i / 8] & (0x80 >>> (i % 8))) != 0;
            }

            return keyUsage;
        }
    catch (Exception e)        {
            throw new CertificateParsingException("cannot construct KeyUsage: " + e);
        }
    }

    static public func createSigAlgName(c: org.bouncycastle.asn1.x509.Certificate): String {
    try        {
            return X509SignatureUtil.getSignatureName(c.getSignatureAlgorithm());
        }
    catch (Exception e)        {
            throw new CertificateParsingException("cannot construct SigAlgName: " + e);
        }
    }

    static public func createSigAlgParams(c: org.bouncycastle.asn1.x509.Certificate): Array<Int8> {
    try        {
            ASN1Encodable parameters = c.getSignatureAlgorithm().getParameters();
            if (null == parameters)
            {
                return null;
            }

            return parameters.toASN1Primitive().getEncoded(ASN1Encoding.DER);
        }
    catch (Exception e)        {
            throw new CertificateParsingException("cannot construct SigAlgParams: " + e);
        }
    }

}