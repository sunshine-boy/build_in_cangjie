// BCEdDSAPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.BCEdDSAPrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::crypto::params::Ed448PrivateKeyParameters
use bouncycastle::crypto::params::Ed448PublicKeyParameters
use bouncycastle::crypto::util::PrivateKeyInfoFactory
use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::jcajce::interfaces::BCKey
use bouncycastle::jcajce::interfaces::EdDSAPrivateKey
use bouncycastle::jcajce::interfaces::EdDSAPublicKey
use bouncycastle::util::Arrays
use bouncycastle::util::Properties
use std::io
use std::security

interface BCEdDSAPrivateKey {

    public func populateFromPrivateKeyInfo(keyInfo: PrivateKeyInfo) {
    let encoding: Array<Int8> = ASN1OctetString.getInstance(keyInfo.parsePrivateKey()).getOctets()
    if (EdECObjectIdentifiers.id_Ed448 == keyInfo.getPrivateKeyAlgorithm(.getAlgorithm()))        {
            eddsaPrivateKey = new Ed448PrivateKeyParameters(encoding);
            eddsaPublicKey = ((Ed448PrivateKeyParameters)eddsaPrivateKey).generatePublicKey() {
    }
    else        {
            eddsaPrivateKey = new Ed25519PrivateKeyParameters(encoding);
            eddsaPublicKey = ((Ed25519PrivateKeyParameters)eddsaPrivateKey).generatePublicKey();
        }
    this.hashCode = calculateHashCode()
    }

    public func getAlgorithm(): String {
    if (Properties.isOverrideSet(Properties.EMULATE_ORACLE)) {
        return "EdDSA"
    }
    return (if((eddsaPrivateKey instanceof Ed448PrivateKeyParameters)) { "Ed448" } else { "Ed25519" })
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            PrivateKeyInfo keyInfo = getPrivateKeyInfo();
            if (keyInfo == null)
            {
                return null;
            }

            return keyInfo.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getPrivateKeyInfo(): PrivateKeyInfo {
    try        {
            ASN1Set attrSet = ASN1Set.getInstance(attributes);
            PrivateKeyInfo privInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(eddsaPrivateKey, attrSet);

            if (hasPublicKey && !Properties.isOverrideSet("org.bouncycastle.pkcs8.v1_info_only"))
            {
                return privInfo;
            }

            return new PrivateKeyInfo(privInfo.getPrivateKeyAlgorithm(), privInfo.parsePrivateKey(), attrSet);
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getPublicKey(): EdDSAPublicKey {
    return BCEdDSAPublicKey(eddsaPublicKey)
    }

    public func toString(): String {
    return Utils.keyToString("Private Key", getAlgorithm(), eddsaPublicKey)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof PrivateKey)) {
        return false
    }
    let other: PrivateKey = (o as PrivateKey)
    let info: PrivateKeyInfo = this.getPrivateKeyInfo()
    let otherInfo: PrivateKeyInfo = (if((other instanceof BCEdDSAPrivateKey)) { ((BCEdDSAPrivateKey)other).getPrivateKeyInfo() } else { PrivateKeyInfo.getInstance(other.getEncoded()) })
    if (info == null || otherInfo == null) {
        return false
    }
    try        {
            boolean algEquals = Arrays.constantTimeAreEqual(info.getPrivateKeyAlgorithm().getEncoded(), otherInfo.getPrivateKeyAlgorithm().getEncoded());
            boolean keyEquals = Arrays.constantTimeAreEqual(info.getPrivateKey().getEncoded(), otherInfo.getPrivateKey().getEncoded());

            return algEquals & keyEquals;
        }
    catch (IOException e)        {
             return false;
        }
    }

    public func hashCode(): Int64 {
    return hashCode
    }

    public func calculateHashCode(): Int64 {
    var publicData: Array<Int8>
    if (eddsaPublicKey instanceof Ed448PublicKeyParameters)        {
            publicData = ((Ed448PublicKeyParameters)eddsaPublicKey).getEncoded() {
    }
    else        {
            publicData = ((Ed25519PublicKeyParameters)eddsaPublicKey).getEncoded();
        }
    let result: Int64 = getAlgorithm().hashCode()
    result = 31 * result + Arrays.hashCode(publicData)
    return result
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    let enc: Array<Int8> = (in.readObject() as Array<Int8>)
    populateFromPrivateKeyInfo(PrivateKeyInfo.getInstance(enc))
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(this.getEncoded())
    }

}