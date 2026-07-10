// HSSPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.HSSPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::util::Exceptions
use bouncycastle::util::io::Streams
use std::io

class HSSPublicKeyParameters {

    static public func getInstance(src: Any): HSSPublicKeyParameters {
    if (src instanceof HSSPublicKeyParameters)        {
            return (HSSPublicKeyParameters) {
        src
    }
    else if (src instanceof DataInputStream)        {
            int L = ((DataInputStream)src).readInt();
            if (L < 1 || L > 8)    // RFC 8554, Section 6.
            {
                throw new IOException("L value of HSS public key out of range: " + L);
            }
            LMSPublicKeyParameters lmsPublicKey = LMSPublicKeyParameters.getInstance(src);
            return new HSSPublicKeyParameters(L, lmsPublicKey);
        }
    else if (src instanceof byte[])        {
            InputStream in = null;
            try // 1.5 / 1.6 compatibility
            {
                in = new DataInputStream(new ByteArrayInputStream((byte[])src));
                HSSPublicKeyParameters pKey = getInstance(in);
                // RFC 8554, Section 5.3 / 6.1: nothing may follow the public key.
                if (in.available() != 0)
                {
                    throw new IOException("unexpected data found after HSS public key");
                }
                return pKey;
            }
            finally
            {
                if (in != null) in.close();
            }
        }
    else if (src instanceof InputStream)        {
            return getInstance(Streams.readAll((InputStream)src));
        }
    throw Error("cannot parse " + src)
    }

    public func getL(): Int64 {
    return l
    }

    public func getLMSPublicKey(): LMSPublicKeyParameters {
    return lmsPublicKey
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let publicKey: HSSPublicKeyParameters = (o as HSSPublicKeyParameters)
    if (l != publicKey.l) {
        return false
    }
    return lmsPublicKey == publicKey.lmsPublicKey
    }

    public func hashCode(): Int64 {
    let result: Int64 = l
    result = 31 * result + lmsPublicKey.hash()
    return result
    }

    public func getEncoded(): Array<Int8> {
    return Composer.compose().u32str(l)            .bytes(lmsPublicKey.getEncoded())            .build()
    }

    public func generateLMSContext(sigEnc: Array<Int8>): LMSContext {
    var signature: HSSSignature
    try        {
            signature = HSSSignature(sigEnc, getL());
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException("cannot parse signature", e);
        }
    let signedPubKeys: Array<LMSSignedPubKey> = signature.getSignedPubKey()
    var key: LMSPublicKeyParameters
    if (signedPubKeys.size != 0)        {
            key = signedPubKeys[signedPubKeys.size - 1].getPublicKey() {
    }
    else        {
            key = this.getLMSPublicKey();
        }
    return key.generateOtsContext(signature.getSignature()).withSignedPublicKeys(signedPubKeys)
    }

    public func verify(context: LMSContext): Bool {
    let passed: Bool = true
    let sigKeys: Array<LMSSignedPubKey> = context.getSignedPubKeys()
    if (sigKeys.size != getL() - 1) {
        return false
    }
    let key: LMSPublicKeyParameters = getLMSPublicKey()
    for (i in 0..sigKeys.size) {
        let sig: LMSSignature = sigKeys[i].getSignature()
        let msg: Array<Int8> = sigKeys[i].getPublicKey().toByteArray()
        passed &= LMS.verifySignature(key, sig, msg)
        key = sigKeys[i].getPublicKey()
    }
    return passed & key.verify(context)
    }

}