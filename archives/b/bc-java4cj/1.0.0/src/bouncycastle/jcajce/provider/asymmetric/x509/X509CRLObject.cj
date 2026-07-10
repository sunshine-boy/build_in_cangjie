// X509CRLObject.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.x509.X509CRLObject
// 模块: bouncycastle::jcajce::provider::asymmetric::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::x509::CertificateList
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::IssuingDistributionPoint
use bouncycastle::jcajce::util::JcaJceHelper
use std::security

class X509CRLObject {

    public func equals(other: Any): Bool {
    if (this == other) {
        return true
    }
    if (other instanceof X509CRLObject)        {
            X509CRLObject otherBC = (X509CRLObject)other;

            if (this.hashValueSet && otherBC.hashValueSet)
            {
                if (this.hashValue != otherBC.hashValue)
                {
                    return false;
                }
            }
            else if (null == internalCRLValue || null == otherBC.internalCRLValue)
            {
                ASN1BitString signature = c.getSignature();
                if (null != signature && !signature == otherBC.c.getSignature()) {
        return false;
                }
            }
    }
    return getInternalCRL().equals(other)
    }

    public func hashCode(): Int64 {
    if (!hashValueSet)        {
            hashValue = getInternalCRL().hashCode() {
        ;
            hashValueSet = true
    }
    return hashValue
    }

    public func getInternalCRL(): X509CRLInternal {
    synchronized (cacheLock)        {
            if (null != internalCRLValue)
            {
                return internalCRLValue;
            }
        }
    var encoding: Array<Int8>
    var ex: CRLException? = null
    try        {
            encoding = getEncoded();
        }
    catch (CRLException e)        {
            ex = e;
            encoding = null;
        }
    let temp: X509CRLInternal = X509CRLInternal(bcHelper, c, sigAlgName,sigAlgParams, isIndirect, encoding, ex)
    synchronized (cacheLock)        {
            if (null == internalCRLValue)
            {
                internalCRLValue = temp;
            }

            return internalCRLValue;
        }
    }

    static public func createSigAlgName(c: CertificateList): String {
    try        {
            return X509SignatureUtil.getSignatureName(c.getSignatureAlgorithm());
        }
    catch (Exception e)        {
            throw new CRLException("CRL contents invalid: " + e);
        }
    }

    static public func createSigAlgParams(c: CertificateList): Array<Int8> {
    try        {
            ASN1Encodable parameters = c.getSignatureAlgorithm().getParameters();
            if (null == parameters)
            {
                return null;
            }

            return parameters.toASN1Primitive().getEncoded(ASN1Encoding.DER);
        }
    catch (Exception e)        {
            throw new CRLException("CRL contents invalid: " + e);
        }
    }

    static public func isIndirectCRL(c: CertificateList): Bool {
    try        {
            byte[] extOctets = getExtensionOctets(c, Extension.issuingDistributionPoint);
            if (null == extOctets)
            {
                return false;
            }

            return IssuingDistributionPoint.getInstance(extOctets).isIndirectCRL();
        }
    catch (Exception e)        {
            throw new ExtCRLException("Exception reading IssuingDistributionPoint", e);
        }
    }

}