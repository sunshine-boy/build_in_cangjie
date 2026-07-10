// GMac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.GMac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Mac
use bouncycastle::crypto::modes::GCMModeCipher
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV

class GMac {

    public func init(params: final CipherParameters) {
    if (params instanceof AEADParameters)        {
            final AEADParameters param = (AEADParameters)params;

            this.macSizeBits = param.getMacSize();

            // GCM is always operated in encrypt mode to calculate MAC
            cipher.init(true, param) {
    }
    else if (params instanceof ParametersWithIV)        {
            final ParametersWithIV param = (ParametersWithIV)params;

            final byte[] iv = param.getIV();
            final KeyParameter keyParam = (KeyParameter)param.getParameters();

            // GCM is always operated in encrypt mode to calculate MAC
            cipher.init(true, new AEADParameters(keyParam, macSizeBits, iv));
        }
    else        {
            throw new IllegalArgumentException("GMAC requires ParametersWithIV or AEADParameters");
        }
    }

    public func getAlgorithmName(): String {
    return cipher.getUnderlyingCipher().getAlgorithmName() + "-GMAC"
    }

    public func getMacSize(): Int64 {
    return macSizeBits / 8
    }

    public func update(in: Int8) {
    cipher.processAADByte(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    try        {
            return cipher.doFinal(out, outOff);
        }
    catch (InvalidCipherTextException e)        {
            // Impossible in encrypt mode
            throw new IllegalStateException(e.toString());
        }
    }

    public func reset() {
    cipher.reset()
    }

}