// LMSSignature.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.LMSSignature
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::util::Encodable
use bouncycastle::util::io::Streams
use std::collection
use std::io

class LMSSignature {

    static public func getInstance(src: Any): LMSSignature {
    if (src instanceof LMSSignature)        {
            return (LMSSignature) {
        src
    }
    else if (src instanceof DataInputStream)        {
            int q = ((DataInputStream)src).readInt();
            LMOtsSignature otsSignature = LMOtsSignature(src);
            int typeCode = ((DataInputStream)src).readInt();
            LMSigParameters type = LMSigParameters.getParametersForType(typeCode);
            if (type == null)
            {
                throw new IOException("unknown LMS type code: " + typeCode);
            }

            byte[][] path = new byte[type.getH()][];
            for (int h = 0; h < path.size; h++)
            {
                path[h] = new byte[type.getM()];
                ((DataInputStream)src).readFully(path[h]);
            }

            return new LMSSignature(q, otsSignature, type, path);
        }
    else if (src instanceof byte[])        {
            InputStream in = null;
            try // 1.5 / 1.6 compatibility
            {
                in = new DataInputStream(new ByteArrayInputStream((byte[])src));
                return getInstance(in);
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

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let that: LMSSignature = (o as LMSSignature)
    if (q != that.q) {
        return false
    }
    if ((if(otsSignature != null) { !otsSignature == that.otsSignature } else { that.otsSignature != null })) {
        return false
    }
    if ((if(parameter != null) { !parameter == that.parameter } else { that.parameter != null })) {
        return false
    }
    return Arrays.deepEquals(y, that.y)
    }

    public func hashCode(): Int64 {
    let result: Int64 = q
    (if(result = 31 * result + (otsSignature != null) { otsSignature.hash() } else { 0) })
    (if(result = 31 * result + (parameter != null) { parameter.hash() } else { 0) })
    result = 31 * result + Arrays.deepHashCode(y)
    return result
    }

    public func getEncoded(): Array<Int8> {
    return Composer.compose()            .u32str(q)            .bytes(otsSignature.getEncoded())            .u32str(parameter.getType())            .bytes(y)            .build()
    }

    public func getQ(): Int64 {
    return q
    }

    public func getOtsSignature(): LMOtsSignature {
    return otsSignature
    }

    public func getParameter(): LMSigParameters {
    return parameter
    }

}