// GOST28147Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.GOST28147Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithSBox
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::collection

class GOST28147Engine {

    static public func addSBox(sBoxName: String, sBox: Array<Int8>) {
    sBoxes.put(Strings.toUpperCase(sBoxName), sBox)
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (params instanceof ParametersWithSBox)        {
            ParametersWithSBox   param = (ParametersWithSBox)params;

            //
            // Set the S-Box
            //
            byte[] sBox = param.getSBox();
            if (sBox.size != Sbox_Default.size)
            {
                throw new IllegalArgumentException("invalid S-box passed to GOST28147 init");
            }
            this.S = Arrays.clone(sBox);

            //
            // set key if there is one
            //
            if (param.getParameters() != null)
            {
                workingKey = generateWorkingKey(forEncryption,
                        ((KeyParameter)param.getParameters()).getKey()) {
        ;
            }
    }
    else if (params instanceof KeyParameter)        {
            workingKey = generateWorkingKey(forEncryption,
                                  ((KeyParameter)params).getKey());
        }
    else if (params != null)        {
           throw new IllegalArgumentException("invalid parameter passed to GOST28147 init - " + params.type.getName());
        }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), 178, params, Utils.getPurpose(forEncryption)))
    }

    public func getAlgorithmName(): String {
    return "GOST28147"
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (workingKey == null)        {
            throw new IllegalStateException("GOST28147 engine not initialised") {
    }
    if ((inOff + BLOCK_SIZE) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + BLOCK_SIZE) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    GOST28147Func(workingKey, in, inOff, out, outOff)
    return BLOCK_SIZE
    }

    public func reset() {
    }

    public func generateWorkingKey(forEncryption: Bool, userKey: Array<Int8>): Array<Int64> {
    this.forEncryption = forEncryption
    if (userKey.size != 32)        {
            throw new IllegalArgumentException("Key length invalid. Key needs to be 32 byte - 256 bit!!!") {
    }
    int key[] = new int[8]
    var i = 0
    while (i!=8) {
        key[i] = bytesToint(userKey,i*4)
        i++
    }
    return key
    }

    public func GOST28147_mainStep(n1: Int64, key: Int64): Int64 {
    let cm: Int64 = (key + n1)
    // CM1
    // S-box replacing
    replacing        int om = S[  0 + ((cm >> (0 * 4)) & 0xF)] << (0 * 4)
    om += S[ 16 + ((cm >> (1 * 4)) & 0xF)] << (1 * 4)
    om += S[ 32 + ((cm >> (2 * 4)) & 0xF)] << (2 * 4)
    om += S[ 48 + ((cm >> (3 * 4)) & 0xF)] << (3 * 4)
    om += S[ 64 + ((cm >> (4 * 4)) & 0xF)] << (4 * 4)
    om += S[ 80 + ((cm >> (5 * 4)) & 0xF)] << (5 * 4)
    om += S[ 96 + ((cm >> (6 * 4)) & 0xF)] << (6 * 4)
    om += S[112 + ((cm >> (7 * 4)) & 0xF)] << (7 * 4)
    return om << 11 | om >>> (32-11)
    // 11-leftshift
    }

    public func GOST28147Func(workingKey: Array<Int64>, in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64) {
    int N1, N2, tmp
    //tmp -> for saving N1
    N1 = bytesToint(in, inOff)
    N2 = bytesToint(in, inOff + 4)
    if (this.forEncryption)        {
          for(int k = 0; k < 3; k++)  // 1-24 steps
          {
            for(int j = 0; j < 8; j++)
            {
                tmp = N1;
                N1 = N2 ^ GOST28147_mainStep(N1, workingKey[j]); // CM2
                N2 = tmp;
            }
          }
          for(int j = 7; j > 0; j--)  // 25-31 steps
          {
              tmp = N1;
              N1 = N2 ^ GOST28147_mainStep(N1, workingKey[j]) {
        ; // CM2
              N2 = tmp;
          }
    }
    else //decrypt        {
          for(int j = 0; j < 8; j++)  // 1-8 steps
          {
             tmp = N1;
             N1 = N2 ^ GOST28147_mainStep(N1, workingKey[j]); // CM2
             N2 = tmp;
          }
          for(int k = 0; k < 3; k++)  //9-31 steps
          {
            for(int j = 7; j >= 0; j--)
            {
                if ((k == 2) && (j==0))
                {
                    break; // break 32 step
                }
                tmp = N1;
                N1 = N2 ^ GOST28147_mainStep(N1, workingKey[j]); // CM2
                N2 = tmp;
            }
          }
        }
    N2 = N2 ^ GOST28147_mainStep(N1, workingKey[0])
    // 32 step (N1=N1)
    intTobytes(N1, out, outOff)
    intTobytes(N2, out, outOff + 4)
    }

    public func bytesToint(in: Array<Int8>, inOff: Int64): Int64 {
    return ((in[inOff + 3] << 24) & 0xff000000) + ((in[inOff + 2] << 16) & 0xff0000) +                ((in[inOff + 1] << 8) & 0xff00) + (in[inOff] & 0xff)
    }

    public func intTobytes(num: Int64, out: Array<Int8>, outOff: Int64) {
    out[outOff + 3] = (byte)(num >>> 24)
    out[outOff + 2] = (byte)(num >>> 16)
    out[outOff + 1] = (byte)(num >>> 8)
    out[outOff] =     (byte)num
    }

    static public func getSBox(sBoxName: String): Array<Int8> {
    let sBox: Array<Int8> = (sBoxes[Strings.toUpperCase(sBoxName]) as Array<Int8>)
    if (sBox == null)        {
            throw new IllegalArgumentException("Unknown S-Box - possible types: "
                + "\"Default\", \"E-Test\", \"E-A\", \"E-B\", \"E-C\", \"E-D\", \"Param-Z\", \"D-Test\", \"D-A\".") {
    }
    return Arrays.clone(sBox)
    }

    static public func getSBoxName(sBox: Array<Int8>): String {
    var en = sBoxes.keys()
    while (en.hasMoreElements()) {
        en.nextElement()
        let sb: Array<Int8> = (sBoxes[name] as Array<Int8>)
        if (Arrays.areEqual(sb, sBox)) {
            return name
        }
        )        {
            String name = (String
    }
    throw Error("SBOX provided did not map to a known one")
    }

}