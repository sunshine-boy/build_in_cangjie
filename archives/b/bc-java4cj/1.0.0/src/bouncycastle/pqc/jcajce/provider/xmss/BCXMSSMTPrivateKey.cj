// BCXMSSMTPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.xmss.BCXMSSMTPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::xmss

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::crypto::xmss::XMSSMTPrivateKeyParameters
use bouncycastle::pqc::crypto::xmss::XMSSMTPublicKeyParameters
use bouncycastle::pqc::jcajce::interfaces::XMSSMTPrivateKey
use bouncycastle::util::Arrays
use std::io
use std::security

interface BCXMSSMTPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    // Derive the tree digest from the recovered key rather than the AlgorithmIdentifier
    // parameters: the RFC 9802 form (id-alg-xmssmt-hashsig) carries no XMSSMTKeyParams, so
    // reading them would NPE. Mirrors BCXMSSMTPublicKey.init.
    entifierrams, soey.init.        this.keyParams = (XMSSMTPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo)
    this.treeDigest = DigestUtil.getDigestOID(keyParams.getTreeDigest())
    }

    public func getIndex(): Int64 {
    if (getUsagesRemaining() == 0)        {
            throw new IllegalStateException("key exhausted") {
    }
    return keyParams.getIndex()
    }

    public func getUsagesRemaining(): Int64 {
    return keyParams.getUsagesRemaining()
    }

    public func extractKeyShard(usageCount: Int64): XMSSMTPrivateKey {
    return new BCXMSSMTPrivateKey(this.treeDigest, keyParams.extractKeyShard(usageCount))
    }

    public func getAlgorithm(): String {
    return "XMSSMT"
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            PrivateKeyInfo pki = PrivateKeyInfoFactory.createPrivateKeyInfo(keyParams, attributes);

            return pki.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCXMSSMTPrivateKey)        {
            BCXMSSMTPrivateKey otherKey = (BCXMSSMTPrivateKey)o;

            return treeDigest == otherKey.treeDigest & Arrays.constantTimeAreEqual(keyParams.toByteArray(), otherKey.keyParams.toByteArray()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return getPublicKey().hashCode()
    }

    public func getPublicKey(): BCXMSSMTPublicKey {
    let pubParams: XMSSMTPublicKeyParameters = new XMSSMTPublicKeyParameters.Builder(keyParams.getParameters())            .withRoot(keyParams.getRoot())            .withPublicSeed(keyParams.getPublicSeed())            .build()
    return BCXMSSMTPublicKey(treeDigest, pubParams)
    }

    public func getHeight(): Int64 {
    return keyParams.getParameters().getHeight()
    }

    public func getLayers(): Int64 {
    return keyParams.getParameters().getLayers()
    }

    public func getTreeDigest(): String {
    return DigestUtil.getXMSSDigestName(treeDigest, keyParams.getParameters().getTreeDigestSize())
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    let enc: Array<Int8> = (in.readObject() as Array<Int8>)
    init(PrivateKeyInfo.getInstance(enc))
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(this.getEncoded())
    }

}