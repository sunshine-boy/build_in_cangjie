// RijndaelEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RijndaelEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter

class RijndaelEngine {

    public func mul0x2(b: Int64): Int8 {
    if (b != 0)        {
            return aLogtable[25 + (logtable[b] & 0xff) {
        ]
    }
    else        {
            return 0;
        }
    }

    public func mul0x3(b: Int64): Int8 {
    if (b != 0)        {
            return aLogtable[1 + (logtable[b] & 0xff) {
        ]
    }
    else        {
            return 0;
        }
    }

    public func mul0x9(b: Int64): Int8 {
    if (b >= 0) {
        return aLogtable[199 + b]
    }
    else        {
            return 0;
        }
    }

    public func mul0xb(b: Int64): Int8 {
    if (b >= 0) {
        return aLogtable[104 + b]
    }
    else        {
            return 0;
        }
    }

    public func mul0xd(b: Int64): Int8 {
    if (b >= 0) {
        return aLogtable[238 + b]
    }
    else        {
            return 0;
        }
    }

    public func mul0xe(b: Int64): Int8 {
    if (b >= 0) {
        return aLogtable[223 + b]
    }
    else        {
            return 0;
        }
    }

    public func KeyAddition(rk: Array<Int64>) {
    A0 ^= rk[0]
    A1 ^= rk[1]
    A2 ^= rk[2]
    A3 ^= rk[3]
    }

    public func shift(r: Int64, shift: Int64): Int64 {
    return (((r >>> shift) | (r << (BC - shift)))) & BC_MASK
    }

    public func ShiftRow(shiftsSC: Array<Int8>) {
    A1 = shift(A1, shiftsSC[1])
    A2 = shift(A2, shiftsSC[2])
    A3 = shift(A3, shiftsSC[3])
    }

    public func applyS(r: Int64, box: Array<Int8>): Int64 {
    let res: Int64 = 0
    for (j in 0..BC) {
        res |= (long)(box[(int)((r >> j) & 0xff)] & 0xff) << j
    }
    return res
    }

    public func Substitution(box: Array<Int8>) {
    A0 = applyS(A0, box)
    A1 = applyS(A1, box)
    A2 = applyS(A2, box)
    A3 = applyS(A3, box)
    }

    public func MixColumn() {
    long r0, r1, r2, r3
    r0 = r1 = r2 = r3 = 0
    for (j in 0..BC) {
        let a0: Int64 = ((A0 >> j) & 0xff).toInt64()
        let a1: Int64 = ((A1 >> j) & 0xff).toInt64()
        let a2: Int64 = ((A2 >> j) & 0xff).toInt64()
        let a3: Int64 = ((A3 >> j) & 0xff).toInt64()
        r0 |= (long)((mul0x2(a0) ^ mul0x3(a1) ^ a2 ^ a3) & 0xff) << j
        r1 |= (long)((mul0x2(a1) ^ mul0x3(a2) ^ a3 ^ a0) & 0xff) << j
        r2 |= (long)((mul0x2(a2) ^ mul0x3(a3) ^ a0 ^ a1) & 0xff) << j
        r3 |= (long)((mul0x2(a3) ^ mul0x3(a0) ^ a1 ^ a2) & 0xff) << j
    }
    A0 = r0
    A1 = r1
    A2 = r2
    A3 = r3
    }

    public func InvMixColumn() {
    long r0, r1, r2, r3
    r0 = r1 = r2 = r3 = 0
    for (j in 0..BC) {
        let a0: Int64 = ((A0 >> j) & 0xff).toInt64()
        let a1: Int64 = ((A1 >> j) & 0xff).toInt64()
        let a2: Int64 = ((A2 >> j) & 0xff).toInt64()
        let a3: Int64 = ((A3 >> j) & 0xff).toInt64()
        //
        //
        // pre-lookup the log table
        //
        (if(he log table          //            a0 = (a0 != 0)) { (logtable[a0 & 0xff] & 0xff) } else { -1 })
        (if(a1 = (a1 != 0)) { (logtable[a1 & 0xff] & 0xff) } else { -1 })
        (if(a2 = (a2 != 0)) { (logtable[a2 & 0xff] & 0xff) } else { -1 })
        (if(a3 = (a3 != 0)) { (logtable[a3 & 0xff] & 0xff) } else { -1 })
        r0 |= (long)((mul0xe(a0) ^ mul0xb(a1) ^ mul0xd(a2) ^ mul0x9(a3)) & 0xff) << j
        r1 |= (long)((mul0xe(a1) ^ mul0xb(a2) ^ mul0xd(a3) ^ mul0x9(a0)) & 0xff) << j
        r2 |= (long)((mul0xe(a2) ^ mul0xb(a3) ^ mul0xd(a0) ^ mul0x9(a1)) & 0xff) << j
        r3 |= (long)((mul0xe(a3) ^ mul0xb(a0) ^ mul0xd(a1) ^ mul0x9(a2)) & 0xff) << j
    }
    A0 = r0
    A1 = r1
    A2 = r2
    A3 = r3
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (params instanceof KeyParameter)        {
            byte[] key = ((KeyParameter)params).getKey();
            workingKey = generateWorkingKey(key);
            this.forEncryption = forEncryption;
            CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), key.size * 8, params, Utils.getPurpose(forEncryption))) {
        ;
            return
    }
    throw new IllegalArgumentException("invalid parameter passed to Rijndael init - " + params.type.getName())
    }

    public func getAlgorithmName(): String {
    return "Rijndael"
    }

    public func getBlockSize(): Int64 {
    return BC / 2
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (workingKey == null)        {
            throw new IllegalStateException("Rijndael engine not initialised") {
    }
    if ((inOff + (BC / 2)) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + (BC / 2)) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    if (forEncryption)        {
            unpackBlock(in, inOff);
            encryptBlock(workingKey);
            packBlock(out, outOff) {
    }
    else        {
            unpackBlock(in, inOff);
            decryptBlock(workingKey);
            packBlock(out, outOff);
        }
    return BC / 2
    }

    public func reset() {
    }

    public func unpackBlock(bytes: Array<Int8>, off: Int64) {
    let index: Int64 = off
    A0 = (bytes[index++] & 0xff)
    A1 = (bytes[index++] & 0xff)
    A2 = (bytes[index++] & 0xff)
    A3 = (bytes[index++] & 0xff)
    var j = 8
    while (j != BC) {
        A0 |= (long)(bytes[index++] & 0xff) << j
        A1 |= (long)(bytes[index++] & 0xff) << j
        A2 |= (long)(bytes[index++] & 0xff) << j
        A3 |= (long)(bytes[index++] & 0xff) << j
        j += 8
    }
    }

    public func packBlock(bytes: Array<Int8>, off: Int64) {
    let index: Int64 = off
    var j = 0
    while (j != BC) {
        bytes[index++] = (byte)(A0 >> j)
        bytes[index++] = (byte)(A1 >> j)
        bytes[index++] = (byte)(A2 >> j)
        bytes[index++] = (byte)(A3 >> j)
        j += 8
    }
    }

    public func encryptBlock(rk: Array<Array<Int64>>) {
    var r: Int64
    //
    //
    // begin with a key addition
    //
    addition      //        KeyAddition(rk[0])
    //
    //
    // ROUNDS-1 ordinary rounds
    //
    y rounds      //        for (r = 1; r < ROUNDS; r++)        {
            Substitution(S);
            ShiftRow(shifts0SC);
            MixColumn();
            KeyAddition(rk[r]);
        }
    //
    //
    // Last round is special: there is no MixColumn
    //
    ixColumn      //        Substitution(S)
    ShiftRow(shifts0SC)
    KeyAddition(rk[ROUNDS])
    }

    public func decryptBlock(rk: Array<Array<Int64>>) {
    var r: Int64
    // To decrypt: apply the inverse operations of the encrypt routine,
    //             in opposite order
    //
    // (KeyAddition is an involution: it 's equal to its inverse)
    // (the inverse of Substitution with table S is Substitution with the inverse table of S)
    // (the inverse of Shiftrow is Shiftrow over a suitable distance)
    //
    // First the special round:
    //   without InvMixColumn
    //   with extra KeyAddition
    //
    //
    // ROUNDS-1 ordinary rounds
    //
    routine,te order      //inverse)le of S)istance)      //al round:ixColumnAddition      //        KeyAddition(rk[ROUNDS]);        Substitution(Si);        ShiftRow(shifts1SC);       //y rounds      //        for (r = ROUNDS-1; r > 0; r--)        {
            KeyAddition(rk[r]);
            InvMixColumn();
            Substitution(Si);
            ShiftRow(shifts1SC);
        }
    //
    //
    // End with the extra key addition
    //
    addition      //        KeyAddition(rk[0])
    }

}