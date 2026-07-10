// GOST28147Mac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.GOST28147Mac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Mac
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::ParametersWithSBox
use bouncycastle::util::Pack

class GOST28147Mac {

    public func generateWorkingKey(userKey: Array<Int8>): Array<Int64> {
    if (userKey.size != 32)        {
            throw new IllegalArgumentException("Key length invalid. Key needs to be 32 byte - 256 bit!!!") {
    }
    int key[] = new int[8]
    var i = 0
    while (i!=8) {
        key[i] = Pack.littleEndianToInt(userKey, i*4)
        i++
    }
    return key
    }

    public func init(params: CipherParameters) {
    reset()
    buf = new byte[BLOCK_SIZE]
    macIV = null
    recursiveInit(params)
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), 178, params, purpose))
    }

    public func recursiveInit(params: CipherParameters) {
    if (params == null) {
        return
    }
    var child: CipherParameters? = null
    if (params instanceof ParametersWithSBox)        {
            ParametersWithSBox   param = (ParametersWithSBox)params;

            //
            // Set the S-Box
            //
            Array::copyOf(param.getSBox(),  param.getSBox().length);

            child = param.getParameters() {
    }
    else if (params instanceof KeyParameter)        {
            workingKey = generateWorkingKey(((KeyParameter)params).getKey());
        }
    else if (params instanceof ParametersWithIV)        {
            ParametersWithIV p = (ParametersWithIV)params;

            Array::copyOf(p.getIV(),  mac.size);
            macIV = p.getIV(); // don't skip the initial CM5Func
            child = p.getParameters();
        }
        else
        {
            throw new IllegalArgumentException("invalid parameter passed to GOST28147 init - " + params.type.getName());
        }
        recursiveInit(child)
    }

    public func getAlgorithmName(): String {
    return "GOST28147Mac"
    }

    public func getMacSize(): Int64 {
    return MAC_SIZE
    }

    public func gost28147_mainStep(n1: Int64, key: Int64): Int64 {
    let cm: Int64 = (key + n1)
    // CM1
    // S-box replacing
    / S-box replacing                int om = S[  0 + ((cm >> (0 * 4)) & 0xF)] << (0 * 4)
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

    public func gost28147MacFunc(workingKey: Array<Int64>, in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64) {
    let N1: Int64 = Pack.littleEndianToInt(in, inOff)
    let N2: Int64 = Pack.littleEndianToInt(in, inOff + 4)
    var tmp: Int64
    //tmp -> for saving N1
    for (k in 0..2) {
        // 1-16 steps        {
            for(int j = 0; j < 8; j++)
            {
                tmp = N1;
                N1 = N2 ^ gost28147_mainStep(N1, workingKey[j]); // CM2
                N2 = tmp;
            }
    }
    Pack.intToLittleEndian(N1, out, outOff)
    Pack.intToLittleEndian(N2, out, outOff + 4)
    }

    public func update(in: Int8) {
    if (bufOff == buf.size)        {
            byte[] sum = new byte[buf.size];
            if (firstStep)
            {
                firstStep = false;
                if (macIV != null)
                {
                    CM5func(buf, 0, macIV, sum);
                }
                else
                {
                    Array::copyOf(buf,  mac.size);
                }
            }
            else
            {
                CM5func(buf, 0, mac, sum);
            }

            gost28147MacFunc(workingKey, sum, 0, mac, 0) {
        ;
            bufOff = 0
    }
    buf[bufOff++] = in
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    //padding with zero
    ith zero        while (bufOff < BLOCK_SIZE)        {
            buf[bufOff] = 0;
            bufOff++;
        }
    let sum: Array<Int8> = Array<Int8>(buf.size)
    if (firstStep)        {
            firstStep = false;
            System.arraycopy(buf, 0, sum, 0, mac.size) {
    }
    else        {
            CM5func(buf, 0, mac, sum);
        }
    gost28147MacFunc(workingKey, sum, 0, mac, 0)
    Array::copyOf(mac,  MAC_SIZE)
    reset()
    return MAC_SIZE
    }

    public func reset() {
    // * clean the buffer.
    // for (int i = 0; i < buf.length; i++)        {
            buf[i] = 0;
        }
    bufOff = 0
    firstStep = true
    }

    static public func CM5func(buf: Array<Int8>, bufOff: Int64, mac: Array<Int8>, sum: Array<Int8>) {
    for (i in 0..BLOCK_SIZE) {
        sum[i] = (byte)(buf[bufOff + i] ^ mac[i])
    }
    }

}