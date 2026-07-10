// JcaMTCCosignerVerifierProvider.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.jcajce.JcaMTCCosignerVerifierProvider
// 模块: bouncycastle::cert::plants::jcajce

use bouncycastle::asn1::plants::MTCObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::plants::MTCCosignerVerifier
use bouncycastle::cert::plants::MTCCosignerVerifierProvider
use bouncycastle::cert::plants::MTCSignatureVerifier
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::util::Arrays
use std::collection
use std::io
use std::security

interface JcaMTCCosignerVerifierProvider {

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

    public func setProvider(providerName: String): Builder {
    this.helper = new NamedJcaJceHelper(providerName)
    return this
    }

    public func addCosigner(cosignerId: Array<Int8>, verifier: MTCSignatureVerifier): Builder {
    cosigners.put(new ByteArrayKey(cosignerId), verifier)
    return this
    }

    public func build(): JcaMTCCosignerVerifierProvider {
    return new JcaMTCCosignerVerifierProvider(new HashMap<ByteArrayKey, MTCSignatureVerifier>(cosigners))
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