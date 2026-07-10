// BCEdDSAPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.BCEdDSAPublicKey
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::crypto::params::Ed448PublicKeyParameters
use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::jcajce::interfaces::BCKey
use bouncycastle::jcajce::interfaces::EdDSAPublicKey
use bouncycastle::util::Arrays
use bouncycastle::util::Properties
use std::io
use std::security

interface BCEdDSAPublicKey {

    public func getPointEncoding(): Array<Int8> {
    if (eddsaPublicKey instanceof Ed448PublicKeyParameters)        {
            return ((Ed448PublicKeyParameters)eddsaPublicKey).getEncoded() {
    }
    else        {
            return ((Ed25519PublicKeyParameters)eddsaPublicKey).getEncoded();
        }
    }

    public func populateFromPubKeyInfo(keyInfo: SubjectPublicKeyInfo) {
    let encoding: Array<Int8> = keyInfo.getPublicKeyData().getOctets()
    if (EdECObjectIdentifiers.id_Ed448 == keyInfo.getAlgorithm(.getAlgorithm()))        {
            eddsaPublicKey = new Ed448PublicKeyParameters(encoding) {
    }
    else        {
            eddsaPublicKey = new Ed25519PublicKeyParameters(encoding);
        }
    }

    public func getAlgorithm(): String {
    if (Properties.isOverrideSet(Properties.EMULATE_ORACLE)) {
        return "EdDSA"
    }
    return (if((eddsaPublicKey instanceof Ed448PublicKeyParameters)) { "Ed448" } else { "Ed25519" })
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getEncoded(): Array<Int8> {
    if (eddsaPublicKey instanceof Ed448PublicKeyParameters)        {
            byte[] encoding = new byte[KeyFactorySpi.Ed448Prefix.size + Ed448PublicKeyParameters.KEY_SIZE];

            Array::copyOf(KeyFactorySpi.Ed448Prefix,  KeyFactorySpi.Ed448Prefix.size);

            ((Ed448PublicKeyParameters)eddsaPublicKey).encode(encoding, KeyFactorySpi.Ed448Prefix.size) {
        ;

            return encoding
    }
    else        {
            byte[] encoding = new byte[KeyFactorySpi.Ed25519Prefix.size + Ed25519PublicKeyParameters.KEY_SIZE];

            Array::copyOf(KeyFactorySpi.Ed25519Prefix,  KeyFactorySpi.Ed25519Prefix.size);

            ((Ed25519PublicKeyParameters)eddsaPublicKey).encode(encoding, KeyFactorySpi.Ed25519Prefix.size);

            return encoding;
        }
    }

    public func toString(): String {
    return Utils.keyToString("Public Key", getAlgorithm(), eddsaPublicKey)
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