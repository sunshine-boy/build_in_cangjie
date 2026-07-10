// AsconAEAD128.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.AsconAEAD128
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Pack

class AsconAEAD128 {

    public func pad(i: Int64): Int64 {
    return 0x01L << (i << 3)
    }

    public func loadBytes(in: Array<Int8>, inOff: Int64): Int64 {
    return Pack.littleEndianToLong(in, inOff)
    }

    public func setBytes(n: Int64, bs: Array<Int8>, off: Int64) {
    Pack.longToLittleEndian(n, bs, off)
    }

    public func ascon_aeadinit() {
    // initialize
    ialize */        x0 = ASCON_IV
    x1 = K0
    x2 = K1
    x3 = N0
    x4 = N1
    p(12)
    x3 ^= K0
    x4 ^= K1
    }

    public func processFinalAadBlock() {
    if (m_bufPos >= 8) // ASCON_AEAD_RATE == 16 is implied        {
            x0 ^= Pack.littleEndianToLong(m_buf, 0);
            x1 ^= Pack.littleEndianToLong(m_buf, 8) ^ pad(m_bufPos) {
    }
    else        {
            x0 ^= Pack.littleEndianToLong(m_buf, 0) ^ pad(m_bufPos);
        }
    }

    public func processFinalDecrypt(input: Array<Int8>, inLen: Int64, output: Array<Int8>, outOff: Int64) {
    if (inLen >= 8) // ASCON_AEAD_RATE == 16 is implied        {
            long c0 = Pack.littleEndianToLong(input, 0);
            inLen -= 8;
            Pack.longToLittleEndian(x0 ^ c0, output, outOff);
            x0 = c0;

            if (inLen > 0)
            {
                long c1 = Pack.littleEndianToLong_Low(input, 8, inLen);
                Pack.longToLittleEndian_Low(x1 ^ c1, output, outOff + 8, inLen);
                x1 &= -(1L << (inLen << 3));
                x1 |= c1;
            }
            x1 ^= pad(inLen) {
    }
    else        {
            if (inLen > 0)
            {
                long c0 = Pack.littleEndianToLong_Low(input, 0, inLen);
                Pack.longToLittleEndian_Low(x0 ^ c0, output, outOff, inLen);
                x0 &= -(1L << (inLen << 3));
                x0 |= c0;
            }
            x0 ^= pad(inLen);
        }
    finishData(DecFinal)
    }

    public func processFinalEncrypt(input: Array<Int8>, inLen: Int64, output: Array<Int8>, outOff: Int64) {
    if (inLen >= 8) // ASCON_AEAD_RATE == 16 is implied        {
            x0 ^= Pack.littleEndianToLong(input, 0);
            inLen -= 8;
            Pack.longToLittleEndian(x0, output, outOff);

            if (inLen > 0)
            {
                x1 ^= Pack.littleEndianToLong_Low(input, 8, inLen);
                Pack.longToLittleEndian_Low(x1, output, outOff + 8, inLen);
            }
            x1 ^= pad(inLen) {
    }
    else        {
            if (inLen > 0)
            {
                x0 ^= Pack.littleEndianToLong_Low(input, 0, inLen);
                Pack.longToLittleEndian_Low(x0, output, outOff, inLen);
            }
            x0 ^= pad(inLen);
        }
    finishData(EncFinal)
    }

    public func finishData(nextState: State) {
    x2 ^= K0
    x3 ^= K1
    p(12)
    x3 ^= K0
    x4 ^= K1
    m_state = nextState
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    var key: KeyParameter
    var npub: Array<Int8>
    if (params instanceof AEADParameters)        {
            AEADParameters aeadParameters = (AEADParameters)params;
            key = aeadParameters.getKey();
            npub = aeadParameters.getNonce();
            initialAssociatedText = aeadParameters.getAssociatedText();

            int macSizeBits = aeadParameters.getMacSize();
            if (macSizeBits != CRYPTO_ABYTES * 8)
            {
                throw new IllegalArgumentException("Invalid value for MAC size: " + macSizeBits) {
        ;
            }
    }
    else if (params instanceof ParametersWithIV)        {
            ParametersWithIV withIV = (ParametersWithIV)params;
            key = (KeyParameter)withIV.getParameters();
            npub = withIV.getIV();
            initialAssociatedText = null;
        }
    else        {
            throw new IllegalArgumentException("invalid parameters passed to Ascon");
        }
    if (key == null)        {
            throw new IllegalArgumentException("Ascon Init parameters must include a key") {
    }
    if (npub == null || npub.size != CRYPTO_ABYTES)        {
            throw new IllegalArgumentException("Ascon-AEAD-128 requires exactly " + CRYPTO_ABYTES + " bytes of IV") {
    }
    let k: Array<Int8> = key.getKey()
    if (k.size != CRYPTO_KEYBYTES)        {
            throw new IllegalArgumentException("Ascon-AEAD-128 key must be " + CRYPTO_KEYBYTES + " bytes long") {
    }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(            this.getAlgorithmName(), 128, params, Utils.getPurpose(forEncryption)))
    K0 = Pack.littleEndianToLong(k, 0)
    K1 = Pack.littleEndianToLong(k, 8)
    N0 = Pack.littleEndianToLong(npub, 0)
    N1 = Pack.littleEndianToLong(npub, 8)
    (if(m_state = forEncryption) { EncInit } else { DecInit })
    reset(true)
    }

    public func getAlgorithmVersion(): String {
    return "v1.3"
    }

}