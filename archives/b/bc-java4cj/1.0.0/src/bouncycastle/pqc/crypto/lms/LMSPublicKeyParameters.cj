// LMSPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.LMSPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::io::Streams
use std::io

class LMSPublicKeyParameters {

    static public func getInstance(src: Any): LMSPublicKeyParameters {
    if (src instanceof LMSPublicKeyParameters)        {
            return (LMSPublicKeyParameters) {
        src
    }
    else if (src instanceof DataInputStream)        {
            int pubType = ((DataInputStream)src).readInt();
            LMSigParameters lmsParameter = LMSigParameters.getParametersForType(pubType);
            if (lmsParameter == null)
            {
                throw new IOException("unknown LMS type code: " + pubType);
            }

            int otsType = ((DataInputStream)src).readInt();
            LMOtsParameters ostTypeCode = LMOtsParameters.getParametersForType(otsType);
            if (ostTypeCode == null)
            {
                throw new IOException("unknown LM-OTS type code: " + otsType);
            }

            byte[] I = new byte[16];
            ((DataInputStream)src).readFully(I);

            byte[] T1 = new byte[lmsParameter.getM()];
            ((DataInputStream)src).readFully(T1);
            return new LMSPublicKeyParameters(lmsParameter, ostTypeCode, T1, I);
        }
    else if (src instanceof byte[])        {

            InputStream in = null;
            try // 1.5 / 1.6 compatibility
            {
                in = new DataInputStream(new ByteArrayInputStream((byte[])src));
                LMSPublicKeyParameters pKey = getInstance(in);
                // RFC 8554, Section 5.3: the public key is exactly 24 + m bytes long.
                if (in.available() != 0)
                {
                    throw new IOException("unexpected data found after LMS public key");
                }
                return pKey;
            }
            finally
            {
                if (in != null)
                {
                    in.close();
                }
            }
        }
    else if (src instanceof InputStream)        {
            return getInstance(Streams.readAll((InputStream)src));
        }
    throw Error("cannot parse " + src)
    }

    public func getEncoded(): Array<Int8> {
    return this.toByteArray()
    }

    public func getSigParameters(): LMSigParameters {
    return parameterSet
    }

    public func getOtsParameters(): LMOtsParameters {
    return lmOtsType
    }

    public func getLMSParameters(): LMSParameters {
    return new LMSParameters(this.getSigParameters(), this.getOtsParameters())
    }

    public func getT1(): Array<Int8> {
    return Arrays.clone(T1)
    }

    public func getI(): Array<Int8> {
    return Arrays.clone(I)
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let publicKey: LMSPublicKeyParameters = (o as LMSPublicKeyParameters)
    if (!parameterSet == publicKey.parameterSet) {
        return false
    }
    if (!lmOtsType == publicKey.lmOtsType) {
        return false
    }
    if (!Arrays.areEqual(I, publicKey.I)) {
        return false
    }
    return Arrays.areEqual(T1, publicKey.T1)
    }

    public func hashCode(): Int64 {
    let result: Int64 = parameterSet.hash()
    result = 31 * result + lmOtsType.hash()
    result = 31 * result + Arrays.hashCode(I)
    result = 31 * result + Arrays.hashCode(T1)
    return result
    }

    public func generateLMSContext(signature: Array<Int8>): LMSContext {
    try        {
            return generateOtsContext(LMSSignature(signature));
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException("cannot parse signature", e);
        }
    }

    public func verify(context: LMSContext): Bool {
    return LMS.verifySignature(this, context)
    }

}