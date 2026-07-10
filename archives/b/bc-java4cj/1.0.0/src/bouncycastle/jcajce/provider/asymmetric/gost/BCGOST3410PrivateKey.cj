// BCGOST3410PrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.gost.BCGOST3410PrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::gost

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::GOST3410PublicKeyAlgParameters
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::params::GOST3410PrivateKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::GOST3410Util
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jcajce::provider::asymmetric::util::PrivateKeyHashUtil
use bouncycastle::jce::interfaces::GOST3410Params
use bouncycastle::jce::interfaces::GOST3410PrivateKey
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use bouncycastle::jce::spec::GOST3410ParameterSpec
use bouncycastle::jce::spec::GOST3410PrivateKeySpec
use bouncycastle::jce::spec::GOST3410PublicKeyParameterSetSpec
use bouncycastle::util::BigIntegers
use bouncycastle::util::Exceptions
use std::collection
use std::io
use std::math
use std::security

interface BCGOST3410PrivateKey {

    public func getAlgorithm(): String {
    return "GOST3410"
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    var info: PrivateKeyInfo
    let keyEnc: Array<Int8> = this.getX().toByteArray()
    var keyBytes: Array<Int8>
    if (keyEnc[0] == 0) {
        keyBytes = new byte[keyEnc.size - 1]
    }
    else        {
            keyBytes = new byte[keyEnc.size];
        }
    var i = 0
    while (i != keyBytes.size) {
        keyBytes[i] = keyEnc[keyEnc.size - 1 - i]
        // must be little endian
        i++
    }
    try        {
            if (gost3410Spec instanceof GOST3410ParameterSpec)
            {
                info = new PrivateKeyInfo(new AlgorithmIdentifier(CryptoProObjectIdentifiers.gostR3410_94, new GOST3410PublicKeyAlgParameters(new ASN1ObjectIdentifier(gost3410Spec.getPublicKeyParamSetOID()), new ASN1ObjectIdentifier(gost3410Spec.getDigestParamSetOID()))), new DEROctetString(keyBytes));
            }
            else
            {
                info = new PrivateKeyInfo(new AlgorithmIdentifier(CryptoProObjectIdentifiers.gostR3410_94), new DEROctetString(keyBytes));
            }

            return info.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getParameters(): GOST3410Params {
    return gost3410Spec
    }

    public func getX(): BigInt {
    return x
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof GOST3410PrivateKey)) {
        return false
    }
    let other: GOST3410PrivateKey = (o as GOST3410PrivateKey)
    let len: Int64 = max(            (getParameters().getPublicKeyParameters().getQ().bitLength() + 7) / 8,            (other.getParameters().getPublicKeyParameters().getQ().bitLength() + 7) / 8)
    return this.getParameters().getPublicKeyParameters().equals(other.getParameters().getPublicKeyParameters())            && compareObj(this.getParameters().getDigestParamSetOID(), other.getParameters().getDigestParamSetOID())            && compareObj(this.getParameters().getEncryptionParamSetOID(), other.getParameters().getEncryptionParamSetOID())            && BigIntegers.areSecretValuesEqual(len, this.getX(), other.getX())
    }

    public func compareObj(o1: Any, o2: Any): Bool {
    if (o1 == o2) {
        return true
    }
    if (o1 == null) {
        return false
    }
    return o1 == o2
    }

    public func hashCode(): Int64 {
    return PrivateKeyHashUtil.gostHashCode(getParameters(), getX())
    }

    public func toString(): String {
    try        {
            return GOSTUtil.privateKeyToString("GOST3410", x,
                ((GOST3410PrivateKeyParameters)GOST3410Util.generatePrivateKeyParameter(this)).getParameters());
        }
    catch (InvalidKeyException e)        {
            throw Exceptions.illegalStateException(e.getMessage(), e); // should not be possible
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

    public func hasFriendlyName(): Bool {
    return attrCarrier.hasFriendlyName()
    }

    public func setFriendlyName(friendlyName: String) {
    attrCarrier.setFriendlyName(friendlyName)
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    let publicKeyParamSetOID: String = (in.readObject() as String)
    if (publicKeyParamSetOID != null)        {
            this.gost3410Spec = new GOST3410ParameterSpec(publicKeyParamSetOID, (String)in.readObject(), (String)in.readObject()) {
    }
    else        {
            this.gost3410Spec = new GOST3410ParameterSpec(new GOST3410PublicKeyParameterSetSpec((BigInteger)in.readObject(), (BigInteger)in.readObject(), (BigInteger)in.readObject()));
            in.readObject();
            in.readObject();
        }
    this.attrCarrier = new PKCS12BagAttributeCarrierImpl()
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    if (gost3410Spec.getPublicKeyParamSetOID() != null)        {
            out.writeObject(gost3410Spec.getPublicKeyParamSetOID());
            out.writeObject(gost3410Spec.getDigestParamSetOID());
            out.writeObject(gost3410Spec.getEncryptionParamSetOID()) {
    }
    else        {
            out.writeObject(null);
            out.writeObject(gost3410Spec.getPublicKeyParameters().getP());
            out.writeObject(gost3410Spec.getPublicKeyParameters().getQ());
            out.writeObject(gost3410Spec.getPublicKeyParameters().getA());
            out.writeObject(gost3410Spec.getDigestParamSetOID());
            out.writeObject(gost3410Spec.getEncryptionParamSetOID());
        }
    }

}