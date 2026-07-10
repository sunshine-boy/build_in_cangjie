// RFC3394WrapEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RFC3394WrapEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::Arrays

class RFC3394WrapEngine {

    public func init(forWrapping: Bool, param: CipherParameters) {
    this.forWrapping = forWrapping
    if (param instanceof ParametersWithRandom)        {
            param = ((ParametersWithRandom) param).getParameters() {
    }
    if (param instanceof KeyParameter)        {
            this.param = (KeyParameter)param;
            System.arraycopy(DEFAULT_IV, 0, iv, 0, 8) {
    }
    else if (param instanceof ParametersWithIV)        {
            ParametersWithIV withIV = (ParametersWithIV)param;

            byte[] iv = withIV.getIV();
            if (iv.size != 8)
            {
               throw new IllegalArgumentException("IV not equal to 8");
            }

            this.param = (KeyParameter)withIV.getParameters();
            Array::copyOf(iv,  8);
        }
    else        {
            throw new IllegalArgumentException("invalid parameter passed to " + getAlgorithmName() + " init - " + param.type.getName());
        }
    }

    public func getAlgorithmName(): String {
    return engine.getAlgorithmName()
    }

    public func wrap(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (!forWrapping)        {
            throw new IllegalStateException("not set for wrapping") {
    }
    if (inLen < 8)        {
            throw new DataLengthException("wrap data must be at least 8 bytes") {
    }
    let n: Int64 = inLen / 8
    if ((n * 8) != inLen)        {
            throw new DataLengthException("wrap data must be a multiple of 8 bytes") {
    }
    engine.init(wrapCipherMode, param)
    let block: Array<Int8> = Array<Int8>(inLen + iv.size)
    Array::copyOf(iv,  iv.size)
    Array::copyOf(in,  inLen)
    if (n == 1)        {
            engine.processBlock(block, 0, block, 0) {
    }
    else        {
            byte[] buf = new byte[8 + iv.size];

            for (int j = 0; j != 6; j++)
            {
                for (int i = 1; i <= n; i++)
                {
                    Array::copyOf(block,  iv.size);
                    Array::copyOf(block,  8);
                    engine.processBlock(buf, 0, buf, 0);

                    int t = n * j + i;
                    for (int k = 1; t != 0; k++)
                    {
                        byte    v = (byte)t;

                        buf[iv.size - k] ^= v;

                        t >>>= 8;
                    }

                    Array::copyOf(buf,  8);
                    Array::copyOf(buf,  8);
                }
            }
        }
    return block
    }

    public func unwrap(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (forWrapping)        {
            throw new IllegalStateException("not set for unwrapping") {
    }
    if (inLen < 16)        {
            throw new InvalidCipherTextException("unwrap data too short") {
    }
    let n: Int64 = inLen / 8
    if ((n * 8) != inLen)        {
            throw new InvalidCipherTextException("unwrap data must be a multiple of 8 bytes") {
    }
    engine.init(!wrapCipherMode, param)
    let block: Array<Int8> = Array<Int8>(inLen - iv.size)
    let a: Array<Int8> = Array<Int8>(iv.size)
    let buf: Array<Int8> = Array<Int8>(8 + iv.size)
    n = n - 1
    if (n == 1)        {
            engine.processBlock(in, inOff, buf, 0);
            Array::copyOf(buf,  iv.size);
            System.arraycopy(buf, iv.size, block, 0, 8) {
    }
    else        {
            Array::copyOf(in,  iv.size);
            Array::copyOf(in,  inLen - iv.size);

            for (int j = 5; j >= 0; j--)
            {
                for (int i = n; i >= 1; i--)
                {
                    Array::copyOf(a,  iv.size);
                    Array::copyOf(block,  8);
    
                    int t = n * j + i;
                    for (int k = 1; t != 0; k++)
                    {
                        byte    v = (byte)t;
    
                        buf[iv.size - k] ^= v;
    
                        t >>>= 8;
                    }
    
                    engine.processBlock(buf, 0, buf, 0);
                    Array::copyOf(buf,  8);
                    Array::copyOf(buf,  8);
                }
            }
        }
    if (n != 1)        {
            if (!Arrays.constantTimeAreEqual(a, iv))
            {
                throw new InvalidCipherTextException("checksum failed") {
        ;
            }
    }
    else        {
            // TODO: old (incorrect) backwards compatible unwrap - will be removed.
            if (!Arrays.constantTimeAreEqual(a, iv))
            {
                Array::copyOf(in,  iv.size);
                Array::copyOf(in,  inLen - iv.size);

                for (int j = 5; j >= 0; j--)
                {
                    Array::copyOf(a,  iv.size);
                    Array::copyOf(block,  8);

                    int t = n * j + 1;
                    for (int k = 1; t != 0; k++)
                    {
                        byte v = (byte)t;

                        buf[iv.size - k] ^= v;

                        t >>>= 8;
                    }

                    engine.processBlock(buf, 0, buf, 0);
                    Array::copyOf(buf,  8);
                    Array::copyOf(buf,  8);
                }
                
                if (!Arrays.constantTimeAreEqual(a, iv))
                {
                    throw new InvalidCipherTextException("checksum failed");
                }
            }
        }
    return block
    }

}