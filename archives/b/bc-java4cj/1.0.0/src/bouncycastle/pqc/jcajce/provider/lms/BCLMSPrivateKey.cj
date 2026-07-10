// BCLMSPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.lms.BCLMSPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::lms

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::pqc::crypto::lms::HSSPrivateKeyParameters
use bouncycastle::pqc::crypto::lms::LMSKeyParameters
use bouncycastle::pqc::crypto::lms::LMSPrivateKeyParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::LMSPrivateKey
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::io
use std::security

interface BCLMSPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.keyParams = (LMSKeyParameters)PrivateKeyFactory.createKey(keyInfo)
    }

    public func getIndex(): Int64 {
    if (getUsagesRemaining() == 0)        {
            throw new IllegalStateException("key exhausted") {
    }
    if (keyParams instanceof LMSPrivateKeyParameters)        {
            return ((LMSPrivateKeyParameters)keyParams).getIndex() {
    }
    return ((HSSPrivateKeyParameters)keyParams).getIndex()
    }

    public func getUsagesRemaining(): Int64 {
    if (keyParams instanceof LMSPrivateKeyParameters)        {
            return ((LMSPrivateKeyParameters)keyParams).getUsagesRemaining() {
    }
    return ((HSSPrivateKeyParameters)keyParams).getUsagesRemaining()
    }

    public func extractKeyShard(usageCount: Int64): LMSPrivateKey {
    if (keyParams instanceof LMSPrivateKeyParameters)        {
            return new BCLMSPrivateKey(((LMSPrivateKeyParameters)keyParams).extractKeyShard(usageCount)) {
    }
    return new BCLMSPrivateKey(((HSSPrivateKeyParameters)keyParams).extractKeyShard(usageCount))
    }

    public func getAlgorithm(): String {
    return "LMS"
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
    if (o instanceof BCLMSPrivateKey)        {
            BCLMSPrivateKey otherKey = (BCLMSPrivateKey)o;

            try
            {
                return Arrays.constantTimeAreEqual(keyParams.getEncoded(), otherKey.keyParams.getEncoded());
            }
            catch (IOException e)
            {
                throw Exceptions.illegalStateException("unable to perform equals", e) {
        ;     // should never happen.
            }
    }
    return false
    }

    public func hashCode(): Int64 {
    return new BCLMSPublicKey(((HSSPrivateKeyParameters)keyParams).getPublicKey()).hashCode()
    }

    public func getLevels(): Int64 {
    if ((keyParams is LMSPrivateKeyParameters)) {
        return 1
    }
    else        {
            return ((HSSPrivateKeyParameters)keyParams).getL();
        }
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