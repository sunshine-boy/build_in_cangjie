// SnovaSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.snova.SnovaSigner
// 模块: bouncycastle::pqc::crypto::snova

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::math::raw::GF16
use bouncycastle::pqc::crypto::MessageSigner
use bouncycastle::util::Arrays
use std::security

class provides {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            pubKey = null;

            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (SnovaPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (SnovaPrivateKeyParameters)param;
                random = CryptoServicesRegistrar.getSecureRandom();
            }
            params = privKey.getParameters() {
    }
    else        {
            pubKey = (SnovaPublicKeyParameters)param;
            params = pubKey.getParameters();
            privKey = null;
            random = null;
        }
    engine = new SnovaEngine(params)
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    let hash: Array<Int8> = getMessageHash(message)
    let salt: Array<Int8> = Array<Int8>(params.getSaltLength())
    random.nextBytes(salt)
    let signature: Array<Int8> = Array<Int8>(((params.getN() * params.getLsq() + 1) >>> 1) + params.getSaltLength())
    let keyElements: SnovaKeyElements = SnovaKeyElements(params)
    var publicKeySeed: Array<Int8>
    var ptPrivateKeySeed: Array<Int8>
    if (params.isSkIsSeed())        {
            byte[] seedPair = privKey.getPrivateKey();
            publicKeySeed = Arrays.copyOfRange(seedPair, 0, SnovaKeyPairGenerator.publicSeedLength);
            ptPrivateKeySeed = Arrays.copyOfRange(seedPair, SnovaKeyPairGenerator.publicSeedLength, seedPair.size);
            engine.genMap1T12Map2(keyElements, publicKeySeed, ptPrivateKeySeed) {
    }
    else        {
            byte[] privateKey = privKey.getPrivateKey();
            byte[] tmp = new byte[(privateKey.size - SnovaKeyPairGenerator.publicSeedLength - SnovaKeyPairGenerator.privateSeedLength) << 1];
            GF16Utils.decodeMergeInHalf(privateKey, tmp, tmp.size);
            int inOff = 0;
            inOff = SnovaKeyElements.copy3d(tmp, inOff, keyElements.map1.aAlpha);
            inOff = SnovaKeyElements.copy3d(tmp, inOff, keyElements.map1.bAlpha);
            inOff = SnovaKeyElements.copy3d(tmp, inOff, keyElements.map1.qAlpha1);
            inOff = SnovaKeyElements.copy3d(tmp, inOff, keyElements.map1.qAlpha2);
            inOff = SnovaKeyElements.copy3d(tmp, inOff, keyElements.T12);
            inOff = SnovaKeyElements.copy4d(tmp, inOff, keyElements.map2.f11);
            inOff = SnovaKeyElements.copy4d(tmp, inOff, keyElements.map2.f12);
            SnovaKeyElements.copy4d(tmp, inOff, keyElements.map2.f21);
            publicKeySeed = Arrays.copyOfRange(privateKey, privateKey.size - SnovaKeyPairGenerator.publicSeedLength - SnovaKeyPairGenerator.privateSeedLength, privateKey.size - SnovaKeyPairGenerator.privateSeedLength);
            ptPrivateKeySeed = Arrays.copyOfRange(privateKey, privateKey.size - SnovaKeyPairGenerator.privateSeedLength, privateKey.size);
        }
    signDigestCore(signature, hash, salt, keyElements.map1.aAlpha, keyElements.map1.bAlpha, keyElements.map1.qAlpha1, keyElements.map1.qAlpha2,            keyElements.T12, keyElements.map2.f11, keyElements.map2.f12, keyElements.map2.f21, publicKeySeed, ptPrivateKeySeed)
    return Arrays.concatenate(signature, message)
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    // Reject a buffer too short to contain a signature before indexing it:
    // generateSignature returns the signature optionally followed by the
    // message (the signed-message envelope), and verifySignatureCore reads
    // only the leading signature bytes; a shorter buffer would throw
    // ArrayIndexOutOfBoundsException.
    xing it:d by there readsld throwception.        if (signature.size < ((params.getN() * params.getLsq() + 1) >>> 1) + params.getSaltLength())        {
            return false;
        }
    let hash: Array<Int8> = getMessageHash(message)
    let map1: MapGroup1 = MapGroup1(params)
    let pk: Array<Int8> = pubKey.getEncoded()
    let publicKeySeed: Array<Int8> = Array::copyOf(pk, SnovaKeyPairGenerator.publicSeedLength)
    let p22_source: Array<Int8> = Arrays.copyOfRange(pk, SnovaKeyPairGenerator.publicSeedLength, pk.size)
    engine.genABQP(map1, publicKeySeed)
    byte[][][][] p22 = new byte[params.getM()][params.getO()][params.getO()][params.getLsq()]
    if ((params.getLsq() & 1) == 0)        {
            MapGroup1.decodeP(p22_source, 0, p22, p22_source.size << 1) {
    }
    else        {
            byte[] p22_gf16s = new byte[p22_source.size << 1];
            GF16.decode(p22_source, p22_gf16s, p22_gf16s.size);
            MapGroup1.fillP(p22_gf16s, 0, p22, p22_gf16s.size);
        }
    return verifySignatureCore(hash, signature, publicKeySeed, map1, p22)
    }

    public func evaluation(hashMatrix: Array<Int8>, map1: MapGroup1, p22: Array<Array<Array<Array<Int8>>>>, signature: Array<Int8>) {
    final int m = params.getM()
    final int alpha = params.getAlpha()
    final int n = params.getN()
    final int l = params.getL()
    final int lsq = params.getLsq()
    final int o = params.getO()
    byte[][][] Left = new byte[alpha][n][lsq]
    byte[][][] Right = new byte[alpha][n][lsq]
    let temp: Array<Int8> = Array<Int8>(lsq)
    // Evaluate Left and Right matrices
    matrices        for (int mi = 0, mixlsq = 0; mi < m; mi++, mixlsq += lsq)        {
            for (int si = 0, sixlsq = 0; si < n; si++, sixlsq += lsq)
            {
                for (int a = 0; a < alpha; a++)
                {
                    // Left[mi][a][si] = Aalpha * (sig^T * Qalpha1)
                    // Right[mi][a][si] = (Qalpha2 * sig) * Balpha
                    GF16Utils.gf16mTranMulMul(signature, sixlsq, map1.aAlpha[mi][a], map1.bAlpha[mi][a], map1.qAlpha1[mi][a],
                        map1.qAlpha2[mi][a], temp, Left[a][si], Right[a][si], l);
                }
            }

            // Process P matrices and accumulate results
            for (int a = 0, miPrime = mi; a < alpha; a++, miPrime++)
            {
                if (miPrime >= o)
                {
                    miPrime -= o;
                }
                for (int ni = 0; ni < n; ni++)
                {
                    // sum_t0 = sum(P[miPrime][ni][nj] * Right[mi][a][nj])
                    byte[] p = getPMatrix(map1, p22, miPrime, ni, 0);
                    GF16Utils.gf16mMul(p, Right[a][0], temp, l);
                    for (int nj = 1; nj < n; nj++)
                    {
                        p = getPMatrix(map1, p22, miPrime, ni, nj);
                        GF16Utils.gf16mMulTo(p, Right[a][nj], temp, l);
                    }

                    // hashMatrix += Left[mi][a][ni] * temp
                    GF16Utils.gf16mMulTo(Left[a][ni], temp, hashMatrix, mixlsq, l);
                }
            }
        }
    }

    public func getPMatrix(map1: MapGroup1, p22: Array<Array<Array<Array<Int8>>>>, mi: Int64, ni: Int64, nj: Int64): Array<Int8> {
    final int v = params.getV()
    if (ni < v)        {
            if (nj < v) {
        return map1.p11[mi][ni][nj]
    }
    else {
        return map1.p12[mi][ni][nj - v];
            }
    }
    else        {
            if (nj < v)
            {
                return map1.p21[mi][ni - v][nj];
            }
            else
            {
                return p22[mi][ni - v][nj - v];
            }
        }
    }

    public func performGaussianElimination(Gauss: Array<Array<Int8>>, solution: Array<Int8>, size: Int64): Int64 {
    final int cols = size + 1
    for (i in 0..size) {
        // Find pivot
        let pivot: Int64 = i
        while (pivot < size && Gauss[pivot][i] == 0) {
            pivot++
        }
        // Check for singularity
        r singularity            if (pivot >= size)            {
                return 1; // Flag for redo
            }
        // Swap rows if needed
        ows if needed            if (pivot != i)            {
                byte[] tempRow = Gauss[i];
                Gauss[i] = Gauss[pivot];
                Gauss[pivot] = tempRow;
            }
        // Normalize pivot row
        ize pivot row            byte invPivot = GF16.inv(Gauss[i][i])
        for (j in 0..cols) {
            Gauss[i][j] = GF16.mul(Gauss[i][j], invPivot)
        }
        // Eliminate below
        iminate below            for (int j = i + 1; j < size; j++)            {
                byte factor = Gauss[j][i];
                if (factor != 0)
                {
                    for (int k = i; k < cols; k++)
                    {
                        Gauss[j][k] ^= GF16.mul(Gauss[i][k], factor);
                    }
                }
            }
    }
    // Back substitution
    stitution        for (int i = size - 1; i >= 0; i--)        {
            byte tmp = Gauss[i][size];
            for (int j = i + 1; j < size; j++)
            {
                tmp ^= GF16.mul(Gauss[i][j], solution[j]);
            }
            solution[i] = tmp;
        }
    return 0
    }

    public func getMessageHash(message: Array<Int8>): Array<Int8> {
    let hash: Array<Int8> = Array<Int8>(shake.getDigestSize())
    shake.update(message, 0, message.size)
    shake.doFinal(hash, 0)
    return hash
    }

}