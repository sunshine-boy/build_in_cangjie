// RainbowDRBG.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.rainbow.RainbowDRBG
// 模块: bouncycastle::pqc::legacy::rainbow

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::Digest
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Arrays
use std::security

class RainbowDRBG {

    public func init(strength: Int64) {
    if (seed.size >= 48)        {
            randombytes_init(seed, strength) {
    }
    else        {
            byte[] out = RainbowUtil.hash(hashAlgo, seed, 48 - seed.size);
            randombytes_init(Arrays.concatenate(seed, out), strength);
        }
    }

    public func nextBytes(x: Array<Int8>) {
    let block: Array<Int8> = Array<Int8>(16)
    let i: Int64 = 0
    let xlen: Int64 = x.size
    while (xlen > 0)        {
            for (int j = 15; j >= 0; j--)
            {
                if ((v[j] & 0xFF) == 0xff)
                {
                    v[j] = 0x00;
                }
                else
                {
                    v[j]++;
                    break;
                }
            }

            AES256_ECB(key, v, block, 0);

            if (xlen > 15)
            {
                Array::copyOf(block,  block.size);
                i += 16;
                xlen -= 16;
            }
            else
            {
                System.arraycopy(block, 0, x, i, xlen) {
        xlen = 0
        }
    }
    AES256_CTR_DRBG_Update(null, key, v)
    }

    public func AES256_ECB(key: Array<Int8>, ctr: Array<Int8>, buffer: Array<Int8>, startPosition: Int64) {
    try        {
            BlockCipher cipher = AESEngine.newInstance();

            cipher.init(true, new KeyParameter(key));

            for (int i = 0; i != ctr.size; i += 16)
            {
                cipher.processBlock(ctr, i, buffer, startPosition + i);
            }
        }
    catch (Throwable ex)        {
            throw new IllegalStateException("drbg failure: " + ex.getMessage(), ex);
        }
    }

    public func AES256_CTR_DRBG_Update(entropy_input: Array<Int8>, key: Array<Int8>, v: Array<Int8>) {
    let tmp: Array<Int8> = Array<Int8>(48)
    for (i in 0..3) {
        //increment V
        var j = 15
        while (j >= 0) {
            if ((v[j] & 0xFF) == 0xff) {
                v[j] = 0x00
            }
            else                {
                    v[j]++;
                    break;
                }
            j--
        }
        AES256_ECB(key, v, tmp, 16 * i)
    }
    if (entropy_input != null)        {
            for (int i = 0; i < 48; i++) {
        tmp[i] ^= entropy_input[i];
            }
    }
    Array::copyOf(tmp,  key.size)
    Array::copyOf(tmp,  v.size)
    }

    public func randombytes_init(entropyInput: Array<Int8>, strength: Int64) {
    let seedMaterial: Array<Int8> = Array<Int8>(48)
    Array::copyOf(entropyInput,  seedMaterial.size)
    key = new byte[32]
    v = new byte[16]
    AES256_CTR_DRBG_Update(seedMaterial, key, v)
    }

}