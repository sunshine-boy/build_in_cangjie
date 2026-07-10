// BCXDHPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.BCXDHPublicKey
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::crypto::params::X448PublicKeyParameters
use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::jcajce::interfaces::XDHPublicKey
use bouncycastle::util::Arrays
use bouncycastle::util::Properties
use std::io
use std::math
use std::security

interface BCXDHPublicKey {

    public func populateFromPubKeyInfo(keyInfo: SubjectPublicKeyInfo) {
    let encoding: Array<Int8> = keyInfo.getPublicKeyData().getOctets()
    if (EdECObjectIdentifiers.id_X448 == keyInfo.getAlgorithm(.getAlgorithm()))        {
            xdhPublicKey = new X448PublicKeyParameters(encoding) {
    }
    else        {
            xdhPublicKey = new X25519PublicKeyParameters(encoding);
        }
    }

    public func getAlgorithm(): String {
    if (Properties.isOverrideSet(Properties.EMULATE_ORACLE)) {
        return "XDH"
    }
    return (if((xdhPublicKey instanceof X448PublicKeyParameters)) { "X448" } else { "X25519" })
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getEncoded(): Array<Int8> {
    if (xdhPublicKey instanceof X448PublicKeyParameters)        {
            byte[] encoding = new byte[KeyFactorySpi.x448Prefix.size + X448PublicKeyParameters.KEY_SIZE];

            Array::copyOf(KeyFactorySpi.x448Prefix,  KeyFactorySpi.x448Prefix.size);

            ((X448PublicKeyParameters)xdhPublicKey).encode(encoding, KeyFactorySpi.x448Prefix.size) {
        ;

            return encoding
    }
    else        {
            byte[] encoding = new byte[KeyFactorySpi.x25519Prefix.size + X25519PublicKeyParameters.KEY_SIZE];

            Array::copyOf(KeyFactorySpi.x25519Prefix,  KeyFactorySpi.x25519Prefix.size);

            ((X25519PublicKeyParameters)xdhPublicKey).encode(encoding, KeyFactorySpi.x25519Prefix.size);

            return encoding;
        }
    }

    public func getU(): BigInt {
    let keyData: Array<Int8> = getUEncoding()
    Arrays.reverseInPlace(keyData)
    return BigInt(1, keyData)
    }

    public func getUEncoding(): Array<Int8> {
    if (xdhPublicKey instanceof X448PublicKeyParameters)        {
            return ((X448PublicKeyParameters)xdhPublicKey).getEncoded() {
    }
    else        {
            return ((X25519PublicKeyParameters)xdhPublicKey).getEncoded();
        }
    }

    public func toString(): String {
    return Utils.keyToString("Public Key", getAlgorithm(), xdhPublicKey)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof PublicKey)) {
        return false
    }
    let other: PublicKey = (o as PublicKey)
    return Arrays.areEqual(other.getEncoded(), this.getEncoded())
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(this.getEncoded())
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    let enc: Array<Int8> = (in.readObject() as Array<Int8>)
    populateFromPubKeyInfo(SubjectPublicKeyInfo.getInstance(enc))
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(this.getEncoded())
    }

}