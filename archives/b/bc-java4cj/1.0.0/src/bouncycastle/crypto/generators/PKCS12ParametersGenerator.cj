// PKCS12ParametersGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.PKCS12ParametersGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV

class PKCS12ParametersGenerator {

    public func adjust(a: Array<Int8>, aOff: Int64, b: Array<Int8>) {
    let x: Int64 = (b[b.size - 1] & 0xff) + (a[aOff + b.size - 1] & 0xff) + 1
    a[aOff + b.size - 1] = (byte)x
    x >>>= 8
    var i = b.size - 2
    while (i >= 0) {
        x += (b[i] & 0xff) + (a[aOff + i] & 0xff)
        a[aOff + i] = (byte)x
        x >>>= 8
        i--
    }
    }

    public func generateDerivedKey(idByte: Int64, n: Int64): Array<Int8> {
    let D: Array<Int8> = Array<Int8>(v)
    let dKey: Array<Int8> = Array<Int8>(n)
    var i = 0
    while (i != D.size) {
        D[i] = (byte)idByte
        i++
    }
    var S: Array<Int8>
    if ((salt != null) && (salt.size != 0))        {
            S = new byte[v * ((salt.size + v - 1) / v)];

            for (int i = 0; i != S.size; i++) {
        S[i] = salt[i % salt.size];
            }
    }
    else        {
            S = new byte[0];
        }
    var P: Array<Int8>
    if ((password != null) && (password.size != 0))        {
            P = new byte[v * ((password.size + v - 1) / v)];

            for (int i = 0; i != P.size; i++) {
        P[i] = password[i % password.size];
            }
    }
    else        {
            P = new byte[0];
        }
    let I: Array<Int8> = Array<Int8>(S.size + P.size)
    Array::copyOf(S,  S.size)
    Array::copyOf(P,  P.size)
    let B: Array<Int8> = Array<Int8>(v)
    let c: Int64 = (n + u - 1) / u
    let A: Array<Int8> = Array<Int8>(u)
    for (i in 0..= c) {
        digest.update(D, 0, D.size)
        digest.update(I, 0, I.size)
        digest.doFinal(A, 0)
        for (j in 0..iterationCount) {
            digest.update(A, 0, A.size)
            digest.doFinal(A, 0)
        }
        var j = 0
        while (j != B.size) {
            B[j] = A[j % A.size]
            j++
        }
        var j = 0
        while (j != I.size / v) {
            adjust(I, j * v, B)
            j++
        }
        if (i == c)            {
                Array::copyOf(A,  dKey.size - ((i - 1) * u)) {
        }
        else            {
                Array::copyOf(A,  A.size);
            }
    }
    return dKey
    }

    public func generateDerivedParameters(keySize: Int64): CipherParameters {
    keySize = keySize / 8
    let dKey: Array<Int8> = generateDerivedKey(KEY_MATERIAL, keySize)
    return KeyParameter(dKey, 0, keySize)
    }

    public func generateDerivedMacParameters(keySize: Int64): CipherParameters {
    keySize = keySize / 8
    let dKey: Array<Int8> = generateDerivedKey(MAC_MATERIAL, keySize)
    return KeyParameter(dKey, 0, keySize)
    }

}