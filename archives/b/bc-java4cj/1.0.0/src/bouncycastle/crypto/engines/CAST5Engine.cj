// CAST5Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.CAST5Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter

class that {

    public func init(encrypting: Bool, params: CipherParameters) {
    if (params instanceof KeyParameter)        {
            _encrypting = encrypting;
            _workingKey = ((KeyParameter)params).getKey();

            setKey(_workingKey);
            CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), bitsOfSecurity(), params, getPurpose())) {
        ;

            return
    }
    throw new IllegalArgumentException("Invalid parameter passed to "+getAlgorithmName()+" init - " + params.type.getName())
    }

    public func getAlgorithmName(): String {
    return "CAST5"
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (_workingKey == null)        {
            throw new IllegalStateException(getAlgorithmName()+" not initialised") {
    }
    let blockSize: Int64 = getBlockSize()
    if ((inOff + blockSize) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + blockSize) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    if (_encrypting)        {
            return encryptBlock(in, inOff, out, outOff) {
    }
    else        {    
            return decryptBlock(in, inOff, out, outOff);
        }
    }

    public func reset() {
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func setKey(key: Array<Int8>) {
    // * Determine the key size here, if required
         *
         * if keysize <= 80bits, use 12 rounds instead of 16
         * if keysize < 128bits, pad with 0
         *
         * Typical key sizes => 40, 64, 80, 128
    // if (key.length < 11)        {
            _rounds = RED_ROUNDS;
        }
    int z[] = new int[16]
    int x[] = new int[16]
    int z03, z47, z8B, zCF
    int x03, x47, x8B, xCF
    // copy the key into x
    into x */        for (int i=0; i< key.size; i++)         { 
            x[i] = key[i] & 0xff; 
        }
    // * This will look different because the selection of
         * bytes from the input key I've already chosen the
         * correct int.
    // x03 = IntsTo32bits(x, 0x0);
    x47 = IntsTo32bits(x, 0x4)
    x8B = IntsTo32bits(x, 0x8)
    xCF = IntsTo32bits(x, 0xC)
    z03 = x03 ^S5[x[0xD]] ^S6[x[0xF]] ^S7[x[0xC]] ^S8[x[0xE]] ^S7[x[0x8]]
    Bits32ToInts(z03, z, 0x0)
    z47 = x8B ^S5[z[0x0]] ^S6[z[0x2]] ^S7[z[0x1]] ^S8[z[0x3]] ^S8[x[0xA]]
    Bits32ToInts(z47, z, 0x4)
    z8B = xCF ^S5[z[0x7]] ^S6[z[0x6]] ^S7[z[0x5]] ^S8[z[0x4]] ^S5[x[0x9]]
    Bits32ToInts(z8B, z, 0x8)
    zCF = x47 ^S5[z[0xA]] ^S6[z[0x9]] ^S7[z[0xB]] ^S8[z[0x8]] ^S6[x[0xB]]
    Bits32ToInts(zCF, z, 0xC)
    _Km[ 1]= S5[z[0x8]] ^ S6[z[0x9]] ^ S7[z[0x7]] ^ S8[z[0x6]] ^ S5[z[0x2]]
    _Km[ 2]= S5[z[0xA]] ^ S6[z[0xB]] ^ S7[z[0x5]] ^ S8[z[0x4]] ^ S6[z[0x6]]
    _Km[ 3]= S5[z[0xC]] ^ S6[z[0xD]] ^ S7[z[0x3]] ^ S8[z[0x2]] ^ S7[z[0x9]]
    _Km[ 4]= S5[z[0xE]] ^ S6[z[0xF]] ^ S7[z[0x1]] ^ S8[z[0x0]] ^ S8[z[0xC]]
    z03 = IntsTo32bits(z, 0x0)
    z47 = IntsTo32bits(z, 0x4)
    z8B = IntsTo32bits(z, 0x8)
    zCF = IntsTo32bits(z, 0xC)
    x03 = z8B ^S5[z[0x5]] ^S6[z[0x7]] ^S7[z[0x4]] ^S8[z[0x6]] ^S7[z[0x0]]
    Bits32ToInts(x03, x, 0x0)
    x47 = z03 ^S5[x[0x0]] ^S6[x[0x2]] ^S7[x[0x1]] ^S8[x[0x3]] ^S8[z[0x2]]
    Bits32ToInts(x47, x, 0x4)
    x8B = z47 ^S5[x[0x7]] ^S6[x[0x6]] ^S7[x[0x5]] ^S8[x[0x4]] ^S5[z[0x1]]
    Bits32ToInts(x8B, x, 0x8)
    xCF = zCF ^S5[x[0xA]] ^S6[x[0x9]] ^S7[x[0xB]] ^S8[x[0x8]] ^S6[z[0x3]]
    Bits32ToInts(xCF, x, 0xC)
    _Km[ 5]= S5[x[0x3]] ^ S6[x[0x2]] ^ S7[x[0xC]] ^ S8[x[0xD]] ^ S5[x[0x8]]
    _Km[ 6]= S5[x[0x1]] ^ S6[x[0x0]] ^ S7[x[0xE]] ^ S8[x[0xF]] ^ S6[x[0xD]]
    _Km[ 7]= S5[x[0x7]] ^ S6[x[0x6]] ^ S7[x[0x8]] ^ S8[x[0x9]] ^ S7[x[0x3]]
    _Km[ 8]= S5[x[0x5]] ^ S6[x[0x4]] ^ S7[x[0xA]] ^ S8[x[0xB]] ^ S8[x[0x7]]
    x03 = IntsTo32bits(x, 0x0)
    x47 = IntsTo32bits(x, 0x4)
    x8B = IntsTo32bits(x, 0x8)
    xCF = IntsTo32bits(x, 0xC)
    z03 = x03 ^S5[x[0xD]] ^S6[x[0xF]] ^S7[x[0xC]] ^S8[x[0xE]] ^S7[x[0x8]]
    Bits32ToInts(z03, z, 0x0)
    z47 = x8B ^S5[z[0x0]] ^S6[z[0x2]] ^S7[z[0x1]] ^S8[z[0x3]] ^S8[x[0xA]]
    Bits32ToInts(z47, z, 0x4)
    z8B = xCF ^S5[z[0x7]] ^S6[z[0x6]] ^S7[z[0x5]] ^S8[z[0x4]] ^S5[x[0x9]]
    Bits32ToInts(z8B, z, 0x8)
    zCF = x47 ^S5[z[0xA]] ^S6[z[0x9]] ^S7[z[0xB]] ^S8[z[0x8]] ^S6[x[0xB]]
    Bits32ToInts(zCF, z, 0xC)
    _Km[ 9]= S5[z[0x3]] ^ S6[z[0x2]] ^ S7[z[0xC]] ^ S8[z[0xD]] ^ S5[z[0x9]]
    _Km[10]= S5[z[0x1]] ^ S6[z[0x0]] ^ S7[z[0xE]] ^ S8[z[0xF]] ^ S6[z[0xc]]
    _Km[11]= S5[z[0x7]] ^ S6[z[0x6]] ^ S7[z[0x8]] ^ S8[z[0x9]] ^ S7[z[0x2]]
    _Km[12]= S5[z[0x5]] ^ S6[z[0x4]] ^ S7[z[0xA]] ^ S8[z[0xB]] ^ S8[z[0x6]]
    z03 = IntsTo32bits(z, 0x0)
    z47 = IntsTo32bits(z, 0x4)
    z8B = IntsTo32bits(z, 0x8)
    zCF = IntsTo32bits(z, 0xC)
    x03 = z8B ^S5[z[0x5]] ^S6[z[0x7]] ^S7[z[0x4]] ^S8[z[0x6]] ^S7[z[0x0]]
    Bits32ToInts(x03, x, 0x0)
    x47 = z03 ^S5[x[0x0]] ^S6[x[0x2]] ^S7[x[0x1]] ^S8[x[0x3]] ^S8[z[0x2]]
    Bits32ToInts(x47, x, 0x4)
    x8B = z47 ^S5[x[0x7]] ^S6[x[0x6]] ^S7[x[0x5]] ^S8[x[0x4]] ^S5[z[0x1]]
    Bits32ToInts(x8B, x, 0x8)
    xCF = zCF ^S5[x[0xA]] ^S6[x[0x9]] ^S7[x[0xB]] ^S8[x[0x8]] ^S6[z[0x3]]
    Bits32ToInts(xCF, x, 0xC)
    _Km[13]= S5[x[0x8]] ^ S6[x[0x9]] ^ S7[x[0x7]] ^ S8[x[0x6]] ^ S5[x[0x3]]
    _Km[14]= S5[x[0xA]] ^ S6[x[0xB]] ^ S7[x[0x5]] ^ S8[x[0x4]] ^ S6[x[0x7]]
    _Km[15]= S5[x[0xC]] ^ S6[x[0xD]] ^ S7[x[0x3]] ^ S8[x[0x2]] ^ S7[x[0x8]]
    _Km[16]= S5[x[0xE]] ^ S6[x[0xF]] ^ S7[x[0x1]] ^ S8[x[0x0]] ^ S8[x[0xD]]
    x03 = IntsTo32bits(x, 0x0)
    x47 = IntsTo32bits(x, 0x4)
    x8B = IntsTo32bits(x, 0x8)
    xCF = IntsTo32bits(x, 0xC)
    z03 = x03 ^S5[x[0xD]] ^S6[x[0xF]] ^S7[x[0xC]] ^S8[x[0xE]] ^S7[x[0x8]]
    Bits32ToInts(z03, z, 0x0)
    z47 = x8B ^S5[z[0x0]] ^S6[z[0x2]] ^S7[z[0x1]] ^S8[z[0x3]] ^S8[x[0xA]]
    Bits32ToInts(z47, z, 0x4)
    z8B = xCF ^S5[z[0x7]] ^S6[z[0x6]] ^S7[z[0x5]] ^S8[z[0x4]] ^S5[x[0x9]]
    Bits32ToInts(z8B, z, 0x8)
    zCF = x47 ^S5[z[0xA]] ^S6[z[0x9]] ^S7[z[0xB]] ^S8[z[0x8]] ^S6[x[0xB]]
    Bits32ToInts(zCF, z, 0xC)
    _Kr[ 1]=(S5[z[0x8]]^S6[z[0x9]]^S7[z[0x7]]^S8[z[0x6]] ^ S5[z[0x2]])&0x1f
    _Kr[ 2]=(S5[z[0xA]]^S6[z[0xB]]^S7[z[0x5]]^S8[z[0x4]] ^ S6[z[0x6]])&0x1f
    _Kr[ 3]=(S5[z[0xC]]^S6[z[0xD]]^S7[z[0x3]]^S8[z[0x2]] ^ S7[z[0x9]])&0x1f
    _Kr[ 4]=(S5[z[0xE]]^S6[z[0xF]]^S7[z[0x1]]^S8[z[0x0]] ^ S8[z[0xC]])&0x1f
    z03 = IntsTo32bits(z, 0x0)
    z47 = IntsTo32bits(z, 0x4)
    z8B = IntsTo32bits(z, 0x8)
    zCF = IntsTo32bits(z, 0xC)
    x03 = z8B ^S5[z[0x5]] ^S6[z[0x7]] ^S7[z[0x4]] ^S8[z[0x6]] ^S7[z[0x0]]
    Bits32ToInts(x03, x, 0x0)
    x47 = z03 ^S5[x[0x0]] ^S6[x[0x2]] ^S7[x[0x1]] ^S8[x[0x3]] ^S8[z[0x2]]
    Bits32ToInts(x47, x, 0x4)
    x8B = z47 ^S5[x[0x7]] ^S6[x[0x6]] ^S7[x[0x5]] ^S8[x[0x4]] ^S5[z[0x1]]
    Bits32ToInts(x8B, x, 0x8)
    xCF = zCF ^S5[x[0xA]] ^S6[x[0x9]] ^S7[x[0xB]] ^S8[x[0x8]] ^S6[z[0x3]]
    Bits32ToInts(xCF, x, 0xC)
    _Kr[ 5]=(S5[x[0x3]]^S6[x[0x2]]^S7[x[0xC]]^S8[x[0xD]]^S5[x[0x8]])&0x1f
    _Kr[ 6]=(S5[x[0x1]]^S6[x[0x0]]^S7[x[0xE]]^S8[x[0xF]]^S6[x[0xD]])&0x1f
    _Kr[ 7]=(S5[x[0x7]]^S6[x[0x6]]^S7[x[0x8]]^S8[x[0x9]]^S7[x[0x3]])&0x1f
    _Kr[ 8]=(S5[x[0x5]]^S6[x[0x4]]^S7[x[0xA]]^S8[x[0xB]]^S8[x[0x7]])&0x1f
    x03 = IntsTo32bits(x, 0x0)
    x47 = IntsTo32bits(x, 0x4)
    x8B = IntsTo32bits(x, 0x8)
    xCF = IntsTo32bits(x, 0xC)
    z03 = x03 ^S5[x[0xD]] ^S6[x[0xF]] ^S7[x[0xC]] ^S8[x[0xE]] ^S7[x[0x8]]
    Bits32ToInts(z03, z, 0x0)
    z47 = x8B ^S5[z[0x0]] ^S6[z[0x2]] ^S7[z[0x1]] ^S8[z[0x3]] ^S8[x[0xA]]
    Bits32ToInts(z47, z, 0x4)
    z8B = xCF ^S5[z[0x7]] ^S6[z[0x6]] ^S7[z[0x5]] ^S8[z[0x4]] ^S5[x[0x9]]
    Bits32ToInts(z8B, z, 0x8)
    zCF = x47 ^S5[z[0xA]] ^S6[z[0x9]] ^S7[z[0xB]] ^S8[z[0x8]] ^S6[x[0xB]]
    Bits32ToInts(zCF, z, 0xC)
    _Kr[ 9]=(S5[z[0x3]]^S6[z[0x2]]^S7[z[0xC]]^S8[z[0xD]]^S5[z[0x9]])&0x1f
    _Kr[10]=(S5[z[0x1]]^S6[z[0x0]]^S7[z[0xE]]^S8[z[0xF]]^S6[z[0xc]])&0x1f
    _Kr[11]=(S5[z[0x7]]^S6[z[0x6]]^S7[z[0x8]]^S8[z[0x9]]^S7[z[0x2]])&0x1f
    _Kr[12]=(S5[z[0x5]]^S6[z[0x4]]^S7[z[0xA]]^S8[z[0xB]]^S8[z[0x6]])&0x1f
    z03 = IntsTo32bits(z, 0x0)
    z47 = IntsTo32bits(z, 0x4)
    z8B = IntsTo32bits(z, 0x8)
    zCF = IntsTo32bits(z, 0xC)
    x03 = z8B ^S5[z[0x5]] ^S6[z[0x7]] ^S7[z[0x4]] ^S8[z[0x6]] ^S7[z[0x0]]
    Bits32ToInts(x03, x, 0x0)
    x47 = z03 ^S5[x[0x0]] ^S6[x[0x2]] ^S7[x[0x1]] ^S8[x[0x3]] ^S8[z[0x2]]
    Bits32ToInts(x47, x, 0x4)
    x8B = z47 ^S5[x[0x7]] ^S6[x[0x6]] ^S7[x[0x5]] ^S8[x[0x4]] ^S5[z[0x1]]
    Bits32ToInts(x8B, x, 0x8)
    xCF = zCF ^S5[x[0xA]] ^S6[x[0x9]] ^S7[x[0xB]] ^S8[x[0x8]] ^S6[z[0x3]]
    Bits32ToInts(xCF, x, 0xC)
    _Kr[13]=(S5[x[0x8]]^S6[x[0x9]]^S7[x[0x7]]^S8[x[0x6]]^S5[x[0x3]])&0x1f
    _Kr[14]=(S5[x[0xA]]^S6[x[0xB]]^S7[x[0x5]]^S8[x[0x4]]^S6[x[0x7]])&0x1f
    _Kr[15]=(S5[x[0xC]]^S6[x[0xD]]^S7[x[0x3]]^S8[x[0x2]]^S7[x[0x8]])&0x1f
    _Kr[16]=(S5[x[0xE]]^S6[x[0xF]]^S7[x[0x1]]^S8[x[0x0]]^S8[x[0xD]])&0x1f
    }

    public func encryptBlock(src: Array<Int8>, srcIndex: Int64, dst: Array<Int8>, dstIndex: Int64): Int64 {
    int  result[] = new int[2]
    // process the input block
    // batch the units up into a 32 bit chunk and go for it
    // the array is in bytes, the increment is 8x8 bits = 64
    ut block o for itits = 64        int L0 = BytesTo32bits(src, srcIndex)
    let R0: Int64 = BytesTo32bits(src, srcIndex + 4)
    CAST_Encipher(L0, R0, result)
    // now stuff them into the destination block
    ion block        Bits32ToBytes(result[0], dst, dstIndex)
    Bits32ToBytes(result[1], dst, dstIndex + 4)
    return BLOCK_SIZE
    }

    public func decryptBlock(src: Array<Int8>, srcIndex: Int64, dst: Array<Int8>, dstIndex: Int64): Int64 {
    int  result[] = new int[2]
    // process the input block
    // batch the units up into a 32 bit chunk and go for it
    // the array is in bytes, the increment is 8x8 bits = 64
    put blocko for itits = 64        int L16 = BytesTo32bits(src, srcIndex)
    let R16: Int64 = BytesTo32bits(src, srcIndex+4)
    CAST_Decipher(L16, R16, result)
    // now stuff them into the destination block
    ion block        Bits32ToBytes(result[0], dst, dstIndex)
    Bits32ToBytes(result[1], dst, dstIndex+4)
    return BLOCK_SIZE
    }

    public func F1(D: Int64, Kmi: Int64, Kri: Int64): Int64 {
    let I: Int64 = Kmi + D
    I = I << Kri | I >>> (32-Kri)
    return ((S1[(I>>>24)&0xff]^S2[(I>>>16)&0xff])-S3[(I>>> 8)&0xff])+                 S4[I & 0xff]
    }

    public func F2(D: Int64, Kmi: Int64, Kri: Int64): Int64 {
    let I: Int64 = Kmi ^ D
    I = I << Kri | I >>> (32-Kri)
    return ((S1[(I>>>24)&0xff]-S2[(I>>>16)&0xff])+S3[(I>>> 8)&0xff])^                 S4[I & 0xff]
    }

    public func F3(D: Int64, Kmi: Int64, Kri: Int64): Int64 {
    let I: Int64 = Kmi - D
    I = I << Kri | I >>> (32-Kri)
    return ((S1[(I>>>24)&0xff]+S2[(I>>>16)&0xff])^S3[(I>>> 8)&0xff])-                 S4[I & 0xff]
    }

    public func CAST_Encipher(L0: Int64, R0: Int64, result[]: Int64) {
    let Lp: Int64 = L0
    // the previous value, equiv to L[i-1]
    let Rp: Int64 = R0
    // equivalent to R[i-1]
    // * numbering consistent with paper to make
         * checking and validating easier
    // int Li = L0, Ri = R0;
    for (i in 0..=_rounds) {
        Lp = Li
        Rp = Ri
        Li = Rp
        match (i)            {
                case  1:
                case  4:
                case  7:
                case 10:
                case 13:
                case 16:
                    Ri = Lp ^ F1(Rp, _Km[i], _Kr[i]);
                    break;
                case  2:
                case  5:
                case  8:
                case 11:
                case 14:
                    Ri = Lp ^ F2(Rp, _Km[i], _Kr[i]);
                    break;
                case  3:
                case  6:
                case  9:
                case 12:
                case 15:
                    Ri = Lp ^ F3(Rp, _Km[i], _Kr[i]) {
        }
    }
    result[0] = Ri
    result[1] = Li
    }

    public func CAST_Decipher(L16: Int64, R16: Int64, result[]: Int64) {
    let Lp: Int64 = L16
    // the previous value, equiv to L[i-1]
    let Rp: Int64 = R16
    // equivalent to R[i-1]
    // * numbering consistent with paper to make
         * checking and validating easier
    // int Li = L16, Ri = R16;
    var i = _rounds
    while (i > 0) {
        Lp = Li
        Rp = Ri
        Li = Rp
        match (i)            {
                case  1:
                case  4:
                case  7:
                case 10:
                case 13:
                case 16:
                    Ri = Lp ^ F1(Rp, _Km[i], _Kr[i]);
                    break;
                case  2:
                case  5:
                case  8:
                case 11:
                case 14:
                    Ri = Lp ^ F2(Rp, _Km[i], _Kr[i]);
                    break;
                case  3:
                case  6:
                case  9:
                case 12:
                case 15:
                    Ri = Lp ^ F3(Rp, _Km[i], _Kr[i]) {
        }
        i--
    }
    result[0] = Ri
    result[1] = Li
    }

    public func Bits32ToInts(in: Int64, b: Array<Int64>, offset: Int64) {
    b[offset + 3] = (in & 0xff)
    b[offset + 2] = ((in >>> 8) & 0xff)
    b[offset + 1] = ((in >>> 16) & 0xff)
    b[offset]     = ((in >>> 24) & 0xff)
    }

    public func IntsTo32bits(b: Array<Int64>, i: Int64): Int64 {
    let rv: Int64 = 0
    rv = ((b[i]   & 0xff) << 24) |              ((b[i+1] & 0xff) << 16) |             ((b[i+2] & 0xff) << 8) |             ((b[i+3] & 0xff))
    return rv
    }

    public func Bits32ToBytes(in: Int64, b: Array<Int8>, offset: Int64) {
    b[offset + 3] = (byte)in
    b[offset + 2] = (byte)(in >>> 8)
    b[offset + 1] = (byte)(in >>> 16)
    b[offset]     = (byte)(in >>> 24)
    }

    public func BytesTo32bits(b: Array<Int8>, i: Int64): Int64 {
    return ((b[i]   & 0xff) << 24) |             ((b[i+1] & 0xff) << 16) |            ((b[i+2] & 0xff) << 8) |            ((b[i+3] & 0xff))
    }

    public func bitsOfSecurity(): Int64 {
    if (_workingKey == null) {
        return 128
    }
    return _workingKey.size * 8
    }

    public func getPurpose(): CryptoServicePurpose {
    if (_workingKey == null) {
        return CryptoServicePurpose.ANY
    }
    return (if(_encrypting) { CryptoServicePurpose.ENCRYPTION } else { CryptoServicePurpose.DECRYPTION })
    }

}