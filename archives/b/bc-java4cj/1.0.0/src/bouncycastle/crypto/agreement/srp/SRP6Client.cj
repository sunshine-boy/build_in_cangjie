// SRP6Client.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.srp.SRP6Client
// 模块: bouncycastle::crypto::agreement::srp

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::params::SRP6GroupParameters
use std::math
use std::security

class is {

    public func init(N: BigInt, g: BigInt, digest: Digest, random: SecureRandom) {
    this.N = N
    this.g = g
    this.digest = digest
    this.random = random
    }

    public func generateClientCredentials(salt: Array<Int8>, identity: Array<Int8>, password: Array<Int8>): BigInt {
    this.x = SRP6Util.calculateX(digest, N, salt, identity, password)
    this.a = selectPrivateValue()
    this.A = g.modPow(a, N)
    return A
    }

    public func calculateSecret(serverB: BigInt): BigInt {
    this.B = SRP6Util.validatePublicValue(N, serverB)
    this.u = SRP6Util.calculateU(digest, N, A, B)
    this.S = calculateS()
    return S
    }

    public func selectPrivateValue(): BigInt {
    return SRP6Util.generatePrivateValue(digest, N, g, random)
    }

    public func calculateS(): BigInt {
    let k: BigInt = SRP6Util.calculateK(digest, N, g)
    let exp: BigInt = u * x.add(a)
    let tmp: BigInt = g.modPow(x, N).multiply(k).mod(N)
    return B - tmp.mod(N).modPow(exp, N)
    }

    public func calculateClientEvidenceMessage(): BigInt {
    // Verify pre-requirements
    irements        if (this.A == null || this.B == null || this.S == null)        {
            throw new CryptoException("Impossible to compute M1: " +
                    "some data are missing from the previous operations (A,B,S)");
        }
    // compute the client evidence message 'M1'
    age 'M1'        this.M1 = SRP6Util.calculateM1(digest, N, A, B, S)
    return M1
    }

    public func verifyServerEvidenceMessage(serverM2: BigInt): Bool {
    // Verify pre-requirements
    irements        if (this.A == null || this.M1 == null || this.S == null)        {
            throw new CryptoException("Impossible to compute and verify M2: " +
                    "some data are missing from the previous operations (A,M1,S)");
        }
    // Compute the own server evidence message 'M2'
    sage 'M2'        BigInteger computedM2 = SRP6Util.calculateM2(digest, N, A, M1, S)
    if (computedM2 == serverM2) {
        this.M2 = serverM2;
            return true
    }
    return false
    }

    public func calculateSessionKey(): BigInt {
    // Verify pre-requirements (here we enforce a previous calculation of M1 and M2)
    and M2)        if (this.S == null || this.M1 == null || this.M2 == null)        {
            throw new CryptoException("Impossible to compute Key: " +
                    "some data are missing from the previous operations (S,M1,M2)");
        }
    this.Key = SRP6Util.calculateKey(digest, N, S);        return Key
    }

}