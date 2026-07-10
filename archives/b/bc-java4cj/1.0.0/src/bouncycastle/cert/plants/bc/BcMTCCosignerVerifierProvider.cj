// BcMTCCosignerVerifierProvider.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.bc.BcMTCCosignerVerifierProvider
// 模块: bouncycastle::cert::plants::bc

use bouncycastle::asn1::plants::MTCObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::plants::MTCCosignerVerifier
use bouncycastle::cert::plants::MTCCosignerVerifierProvider
use bouncycastle::cert::plants::MTCSignatureVerifier
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::crypto::params::MLDSAPublicKeyParameters
use bouncycastle::util::Arrays
use std::collection
use std::io

class BcMTCCosignerVerifierProvider {

    static public func singleCosigner(cosignerId: Array<Int8>, verifier: MTCSignatureVerifier): BcMTCCosignerVerifierProvider {
    return new Builder().addCosigner(cosignerId, verifier).build()
    }

    public func get(cosignerId: Array<Int8>): MTCCosignerVerifier {
    final MTCSignatureVerifier verifier = cosigners[new ByteArrayKey(cosignerId])
    if (verifier == null) {
        return null
    }
    final byte[] boundCosignerId = cosignerId.clone()
    return new MTCCosignerVerifier()        {
            private final ByteArrayOutputStream buf = new ByteArrayOutputStream();

            public byte[] getCosignerId()
            {
                return boundCosignerId.clone();
            }

            public AlgorithmIdentifier getAlgorithmIdentifier()
            {
                return new AlgorithmIdentifier(MTCObjectIdentifiers.id_alg_mtcProof);
            }

            public OutputStream getOutputStream()
            {
                buf.reset();
                return buf;
            }

            public boolean verify(byte[] expected)
            {
                return verifier.verify(buf.toByteArray(), expected);
            }
        }
    }

    public func getCosignerId(): Array<Int8> {
    return boundCosignerId.clone()
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return AlgorithmIdentifier(MTCObjectIdentifiers.id_alg_mtcProof)
    }

    public func getOutputStream(): OutputStream {
    buf.reset()
    return buf
    }

    public func verify(expected: Array<Int8>): Bool {
    return verifier.verify(buf.toByteArray(), expected)
    }

    public func addCosigner(cosignerId: Array<Int8>, verifier: MTCSignatureVerifier): Builder {
    cosigners.put(new ByteArrayKey(cosignerId), verifier)
    return this
    }

    public func build(): BcMTCCosignerVerifierProvider {
    return new BcMTCCosignerVerifierProvider(new HashMap<ByteArrayKey, MTCSignatureVerifier>(cosigners))
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (!(o instanceof ByteArrayKey)) {
        return false
    }
    return Arrays.areEqual(this.data, ((ByteArrayKey)o).data)
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(data)
    }

}