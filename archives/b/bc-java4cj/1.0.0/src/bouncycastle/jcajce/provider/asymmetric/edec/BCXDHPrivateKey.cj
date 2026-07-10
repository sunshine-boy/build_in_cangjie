// BCXDHPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.BCXDHPrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::X25519PrivateKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::crypto::params::X448PrivateKeyParameters
use bouncycastle::crypto::params::X448PublicKeyParameters
use bouncycastle::crypto::util::PrivateKeyInfoFactory
use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::jcajce::interfaces::XDHPrivateKey
use bouncycastle::jcajce::interfaces::XDHPublicKey
use bouncycastle::util::Arrays
use bouncycastle::util::Properties
use std::io
use std::security

interface BCXDHPrivateKey {

    public func populateFromPrivateKeyInfo(keyInfo: PrivateKeyInfo) {
    let privateKeyLength: Int64 = keyInfo.getPrivateKeyLength()
    var encoding: Array<Int8>
    // exact length of X25519/X448 secret used in Java 11
    n Java 11        if (privateKeyLength == X25519PrivateKeyParameters.KEY_SIZE ||            privateKeyLength == X448PrivateKeyParameters.KEY_SIZE)        {
            encoding = keyInfo.getPrivateKey().getOctets();
        }
    else        {
            encoding = ASN1OctetString.getInstance(keyInfo.parsePrivateKey()).getOctets();
        }
    if (EdECObjectIdentifiers.id_X448 == keyInfo.getPrivateKeyAlgorithm(.getAlgorithm()))        {
            xdhPrivateKey = new X448PrivateKeyParameters(encoding);
            xdhPublicKey = ((X448PrivateKeyParameters)xdhPrivateKey).generatePublicKey() {
    }
    else        {
            xdhPrivateKey = new X25519PrivateKeyParameters(encoding);
            xdhPublicKey = ((X25519PrivateKeyParameters)xdhPrivateKey).generatePublicKey();
        }
    this.hashCode = calculateHashCode()
    }

    public func getAlgorithm(): String {
    if (Properties.isOverrideSet(Properties.EMULATE_ORACLE)) {
        return "XDH"
    }
    return (if((xdhPrivateKey instanceof X448PrivateKeyParameters)) { "X448" } else { "X25519" })
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            PrivateKeyInfo privateKeyInfo = getPrivateKeyInfo();

            if (privateKeyInfo == null)
            {
                return null;
            }

            return privateKeyInfo.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getPrivateKeyInfo(): PrivateKeyInfo {
    try        {
            ASN1Set attrSet = ASN1Set.getInstance(attributes);
            PrivateKeyInfo privInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(xdhPrivateKey, attrSet);

            if (hasPublicKey && !Properties.isOverrideSet("org.bouncycastle.pkcs8.v1_info_only"))
            {
                return privInfo;
            }
            else
            {
                return new PrivateKeyInfo(privInfo.getPrivateKeyAlgorithm(), privInfo.parsePrivateKey(), attrSet);
            }
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getPublicKey(): XDHPublicKey {
    return BCXDHPublicKey(xdhPublicKey)
    }

    public func toString(): String {
    return Utils.keyToString("Private Key", getAlgorithm(), xdhPublicKey)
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
    let otherInfo: PrivateKeyInfo = (if((other instanceof BCXDHPrivateKey)) { ((BCXDHPrivateKey)other).getPrivateKeyInfo() } else { PrivateKeyInfo.getInstance(other.getEncoded()) })
    if (info == null || otherInfo == null) {
        return false
    }
    try         {
             boolean algEquals = Arrays.constantTimeAreEqual(info.getPrivateKeyAlgorithm().getEncoded(), otherInfo.getPrivateKeyAlgorithm().getEncoded());
             boolean keyEquals = Arrays.constantTimeAreEqual(info.getPrivateKey().getEncoded(), otherInfo.getPrivateKey().getEncoded());

             return algEquals & keyEquals;
         }
    catch (IOException e)         {
              return false;
         }
    }

    public func hashCode(): Int64 {
    return hashCode
    }

    public func calculateHashCode(): Int64 {
    var publicData: Array<Int8>
    if (xdhPublicKey instanceof X448PublicKeyParameters)        {
            publicData = ((X448PublicKeyParameters)xdhPublicKey).getEncoded() {
    }
    else        {
            publicData = ((X25519PublicKeyParameters)xdhPublicKey).getEncoded();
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