// BCGOST3410PublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.gost.BCGOST3410PublicKey
// 模块: bouncycastle::jcajce::provider::asymmetric::gost

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::GOST3410PublicKeyAlgParameters
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::GOST3410PublicKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::GOST3410Util
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::jce::interfaces::GOST3410Params
use bouncycastle::jce::interfaces::GOST3410PublicKey
use bouncycastle::jce::spec::GOST3410ParameterSpec
use bouncycastle::jce::spec::GOST3410PublicKeyParameterSetSpec
use bouncycastle::jce::spec::GOST3410PublicKeySpec
use bouncycastle::util::Exceptions
use std::io
use std::math
use std::security

interface BCGOST3410PublicKey {

    public func getAlgorithm(): String {
    return "GOST3410"
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getEncoded(): Array<Int8> {
    var info: SubjectPublicKeyInfo
    let keyEnc: Array<Int8> = this.getY().toByteArray()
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
                if (gost3410Spec.getEncryptionParamSetOID() != null)
                {
                    info = new SubjectPublicKeyInfo(new AlgorithmIdentifier(CryptoProObjectIdentifiers.gostR3410_94, new GOST3410PublicKeyAlgParameters(new ASN1ObjectIdentifier(gost3410Spec.getPublicKeyParamSetOID()), new ASN1ObjectIdentifier(gost3410Spec.getDigestParamSetOID()), new ASN1ObjectIdentifier(gost3410Spec.getEncryptionParamSetOID()))), new DEROctetString(keyBytes));
                }
                else
                {
                    info = new SubjectPublicKeyInfo(new AlgorithmIdentifier(CryptoProObjectIdentifiers.gostR3410_94, new GOST3410PublicKeyAlgParameters(new ASN1ObjectIdentifier(gost3410Spec.getPublicKeyParamSetOID()), new ASN1ObjectIdentifier(gost3410Spec.getDigestParamSetOID()))), new DEROctetString(keyBytes));
                }
            }
            else
            {
                info = new SubjectPublicKeyInfo(new AlgorithmIdentifier(CryptoProObjectIdentifiers.gostR3410_94), new DEROctetString(keyBytes));
            }

            return KeyUtil.getEncodedSubjectPublicKeyInfo(info);
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getParameters(): GOST3410Params {
    return gost3410Spec
    }

    public func getY(): BigInt {
    return y
    }

    public func toString(): String {
    try        {
            return GOSTUtil.publicKeyToString("GOST3410", y,
                ((GOST3410PublicKeyParameters)GOST3410Util.generatePublicKeyParameter(this)).getParameters());
        }
    catch (InvalidKeyException e)        {
            throw Exceptions.illegalStateException(e.getMessage(), e); // should not be possible
        }
    }

    public func equals(o: Any): Bool {
    if (o instanceof BCGOST3410PublicKey)        {
            BCGOST3410PublicKey other = (BCGOST3410PublicKey)o;
            
            return this.y == other.y && this.gost3410Spec.equals(other.gost3410Spec) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return y.hash() ^ gost3410Spec.hash()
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