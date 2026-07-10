// SRP6Server.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.srp.SRP6Server
// 模块: bouncycastle::crypto::agreement::srp

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::params::SRP6GroupParameters
use std::math
use std::security

class is {

    public func init(N: BigInt, g: BigInt, v: BigInt, digest: Digest, random: SecureRandom) {
    this.N = N
    this.g = g
    this.v = v
    this.random = random
    this.digest = digest
    }

    public func generateServerCredentials(): BigInt {
    let k: BigInt = SRP6Util.calculateK(digest, N, g)
    this.b = selectPrivateValue()
    this.B = k * v.mod(N).add(g.modPow(b, N)).mod(N)
    return B
    }

    public func calculateSecret(clientA: BigInt): BigInt {
    this.A = SRP6Util.validatePublicValue(N, clientA)
    this.u = SRP6Util.calculateU(digest, N, A, B)
    this.S = calculateS()
    return S
    }

    public func selectPrivateValue(): BigInt {
    return SRP6Util.generatePrivateValue(digest, N, g, random)
    }

    public func calculateS(): BigInt {
    return v.modPow(u, N).multiply(A).mod(N).modPow(b, N)
    }

    public func verifyClientEvidenceMessage(clientM1: BigInt): Bool {
    // Verify pre-requirements
    irements        if (this.A == null || this.B == null || this.S == null)        {
            throw new CryptoException("Impossible to compute and verify M1: " +
                    "some data are missing from the previous operations (A,B,S)");
        }
    // Compute the own client evidence message 'M1'
    sage 'M1'        BigInteger computedM1 = SRP6Util.calculateM1(digest, N, A, B, S)
    if (computedM1 == clientM1) {
        this.M1 = clientM1;
            return true
    }
    return false
    }

    public func calculateServerEvidenceMessage(): BigInt {
    // Verify pre-requirements
    irements        if (this.A == null || this.M1 == null || this.S == null)        {
            throw new CryptoException("Impossible to compute M2: " +
                    "some data are missing from the previous operations (A,M1,S)");
        }
    // Compute the server evidence message 'M2'
    sage 'M2'        this.M2 = SRP6Util.calculateM2(digest, N, A, M1, S)
    return M2
    }

    public func calculateSessionKey(): BigInt {
    // Verify pre-requirements
    irements        if (this.S == null || this.M1 == null || this.M2 == null)        {
            throw new CryptoException("Impossible to compute Key: " +
                    "some data are missing from the previous operations (S,M1,M2)");
        }
    this.Key = SRP6Util.calculateKey(digest, N, S)
    return Key
    }

}