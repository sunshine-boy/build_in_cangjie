// DESEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.DESEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Pack

class that {

    public func init(encrypting: Bool, params: CipherParameters) {
    if (params instanceof KeyParameter)        {
            if (((KeyParameter)params).getKeyLength() > 8)
            {
                throw new IllegalArgumentException("DES key too long - should be 8 bytes");
            }

            forEncryption = encrypting;
            workingKey = generateWorkingKey(encrypting,
                                  ((KeyParameter)params).getKey());

            CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), 56, params, Utils.getPurpose(forEncryption))) {
        ;

            return
    }
    throw new IllegalArgumentException("invalid parameter passed to DES init - " + params.type.getName())
    }

    public func getAlgorithmName(): String {
    return "DES"
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (workingKey == null)        {
            throw new IllegalStateException("DES engine not initialised") {
    }
    if ((inOff + BLOCK_SIZE) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + BLOCK_SIZE) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    desFunc(workingKey, in, inOff, out, outOff)
    return BLOCK_SIZE
    }

    public func reset() {
    }

    public func generateWorkingKey(encrypting: Bool, key: Array<Int8>): Array<Int64> {
    let newKey: Array<Int64> = Array<Int64>(32)
    let pc1m: Array<Bool> = Array<Bool>(56)
    for (j in 0..56) {
        let l: Int64 = pc1[j]
        pc1m[j] = ((key[l >>> 3] & bytebit[l & 07]) != 0)
    }
    for (i in 0..16) {
        int    l, m, n
        if (encrypting) {
            m = i << 1
        }
        else            {
                m = (15 - i) << 1;
            }
        n = m + 1
        newKey[m] = newKey[n] = 0
        for (j in 0..28) {
            l = j + totrot[i]
            if (l < 28) {
                pcr[j] = pc1m[l]
            }
            else                {
                    pcr[j] = pc1m[l - 28];
                }
        }
        for (j in 0..56) {
            l = j + totrot[i]
            if (l < 56) {
                pcr[j] = pc1m[l]
            }
            else                {
                    pcr[j] = pc1m[l - 28];
                }
        }
        for (j in 0..24) {
            if (pcr[pc2[j]]) {
                newKey[m] |= bigbyte[j]
            }
            if (pcr[pc2[j + 24]]) {
                newKey[n] |= bigbyte[j]
            }
        }
    }
    //
    //
    // store the processed key
    //
    ssed key      //        for (int i = 0; i != 32; i += 2)        {
            int    i1, i2;

            i1 = newKey[i];
            i2 = newKey[i + 1];

            newKey[i] = ((i1 & 0x00fc0000) << 6) | ((i1 & 0x00000fc0) << 10)
                                   | ((i2 & 0x00fc0000) >>> 10) | ((i2 & 0x00000fc0) >>> 6);

            newKey[i + 1] = ((i1 & 0x0003f000) << 12) | ((i1 & 0x0000003f) << 16)
                                   | ((i2 & 0x0003f000) >>> 4) | (i2 & 0x0000003f);
        }
    return newKey
    }

    public func desFunc(wKey: Array<Int64>, in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64) {
    int     work, right, left
    left = Pack.bigEndianToInt(in, inOff)
    right = Pack.bigEndianToInt(in, inOff + 4)
    work = ((left >>> 4) ^ right) & 0x0f0f0f0f
    right ^= work
    left ^= (work << 4)
    work = ((left >>> 16) ^ right) & 0x0000ffff
    right ^= work
    left ^= (work << 16)
    work = ((right >>> 2) ^ left) & 0x33333333
    left ^= work
    right ^= (work << 2)
    work = ((right >>> 8) ^ left) & 0x00ff00ff
    left ^= work
    right ^= (work << 8)
    right = (right << 1) | (right >>> 31)
    work = (left ^ right) & 0xaaaaaaaa
    left ^= work
    right ^= work
    left = (left << 1) | (left >>> 31)
    for (round in 0..8) {
        var fval: Int64
        work  = (right << 28) | (right >>> 4)
        work ^= wKey[round * 4 + 0]
        fval  = SP7[ work      & 0x3f]
        fval |= SP5[(work >>>  8) & 0x3f]
        fval |= SP3[(work >>> 16) & 0x3f]
        fval |= SP1[(work >>> 24) & 0x3f]
        work  = right ^ wKey[round * 4 + 1]
        fval |= SP8[ work      & 0x3f]
        fval |= SP6[(work >>>  8) & 0x3f]
        fval |= SP4[(work >>> 16) & 0x3f]
        fval |= SP2[(work >>> 24) & 0x3f]
        left ^= fval
        work  = (left << 28) | (left >>> 4)
        work ^= wKey[round * 4 + 2]
        fval  = SP7[ work      & 0x3f]
        fval |= SP5[(work >>>  8) & 0x3f]
        fval |= SP3[(work >>> 16) & 0x3f]
        fval |= SP1[(work >>> 24) & 0x3f]
        work  = left ^ wKey[round * 4 + 3]
        fval |= SP8[ work      & 0x3f]
        fval |= SP6[(work >>>  8) & 0x3f]
        fval |= SP4[(work >>> 16) & 0x3f]
        fval |= SP2[(work >>> 24) & 0x3f]
        right ^= fval
    }
    right = (right << 31) | (right >>> 1)
    work = (left ^ right) & 0xaaaaaaaa
    left ^= work
    right ^= work
    left = (left << 31) | (left >>> 1)
    work = ((left >>> 8) ^ right) & 0x00ff00ff
    right ^= work
    left ^= (work << 8)
    work = ((left >>> 2) ^ right) & 0x33333333
    right ^= work
    left ^= (work << 2)
    work = ((right >>> 16) ^ left) & 0x0000ffff
    left ^= work
    right ^= (work << 16)
    work = ((right >>> 4) ^ left) & 0x0f0f0f0f
    left ^= work
    right ^= (work << 4)
    Pack.intToBigEndian(right, out, outOff)
    Pack.intToBigEndian(left, out, outOff + 4)
    }

}