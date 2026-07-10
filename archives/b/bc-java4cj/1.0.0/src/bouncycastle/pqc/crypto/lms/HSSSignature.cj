// HSSSignature.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.HSSSignature
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::util::Arrays
use bouncycastle::util::Encodable
use bouncycastle::util::Objects
use bouncycastle::util::io::Streams
use std::io

class HSSSignature {

    static public func getInstance(src: Any, L: Int64): HSSSignature {
    if (src instanceof HSSSignature)        {
            return (HSSSignature) {
        src
    }
    else if (src instanceof DataInputStream)        {

            int lminus = ((DataInputStream)src).readInt();
            if (lminus != L - 1)
            {
                throw new IllegalStateException("nspk exceeded maxNspk");
            }
            LMSSignedPubKey[] signedPubKeys = new LMSSignedPubKey[lminus];
            if (lminus != 0)
            {
                for (int t = 0; t < signedPubKeys.size; t++)
                {
                    signedPubKeys[t] = new LMSSignedPubKey(LMSSignature(src), LMSPublicKeyParameters.getInstance(src));
                }
            }
            LMSSignature sig = LMSSignature(src);

            return new HSSSignature(lminus, signedPubKeys, sig);
        }
    else if (src instanceof byte[])        {
            InputStream in = null;
            try // 1.5 / 1.6 compatibility
            {
                in = new DataInputStream(new ByteArrayInputStream((byte[])src));
                HSSSignature hssSignature = getInstance(in, L);
                if (in.available() != 0)
                {
                    throw new IOException("unexpected data found after HSS signature");
                }
                return hssSignature;
            }
            finally
            {
               if (in != null) in.close();
            }
        }
    else if (src instanceof InputStream)        {
            return getInstance(Streams.readAll((InputStream)src),L);
        }
    throw Error("cannot parse " + src)
    }

    public func getlMinus1(): Int64 {
    return lMinus1
    }

    public func getSignedPubKey(): Array<LMSSignedPubKey> {
    return signedPubKey
    }

    public func getSignature(): LMSSignature {
    return signature
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let that: HSSSignature = (o as HSSSignature)
    return this.lMinus1 == that.lMinus1            && Arrays.areEqual(this.signedPubKey, that.signedPubKey)            && Objects.areEqual(this.signature, that.signature)
    }

    public func hashCode(): Int64 {
    let result: Int64 = lMinus1
    result = 31 * result + Arrays.hashCode(signedPubKey)
    result = 31 * result + Objects.hashCode(signature)
    return result
    }

    public func getEncoded(): Array<Int8> {
    let composer: Composer = Composer.compose()
    composer.u32str(lMinus1)
    if (signedPubKey != null)        {
            for (LMSSignedPubKey sigPub : signedPubKey)
            {
                composer.bytes(sigPub) {
        ;
            }
    }
    composer.bytes(signature)
    return composer.build()
    }

}