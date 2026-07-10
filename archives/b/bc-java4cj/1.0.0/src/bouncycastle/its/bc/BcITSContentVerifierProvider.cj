// BcITSContentVerifierProvider.cj — 自动翻译
// 源: org.bouncycastle.its.bc.BcITSContentVerifierProvider
// 模块: bouncycastle::its::bc

use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::Digest
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::signers::DSADigestSigner
use bouncycastle::crypto::signers::ECDSASigner
use bouncycastle::its::ITSCertificate
use bouncycastle::its::operator::ITSContentVerifierProvider
use bouncycastle::oer::OEREncoder
use bouncycastle::oer::its::ieee1609dot2::ToBeSignedCertificate
use bouncycastle::oer::its::ieee1609dot2::VerificationKeyIndicator
use bouncycastle::oer::its::ieee1609dot2::basetypes::PublicVerificationKey
use bouncycastle::oer::its::template::ieee1609dot2::IEEE1609dot2
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::bc::BcDefaultDigestProvider
use bouncycastle::util::Arrays
use std::io

class BcITSContentVerifierProvider {

    public func getAssociatedCertificate(): ITSCertificate {
    return issuer
    }

    public func hasAssociatedCertificate(): Bool {
    return issuer != null
    }

    public func get(verifierAlgorithmIdentifier: final int): ContentVerifier {
    if (sigChoice != verifierAlgorithmIdentifier)        {
            throw new OperatorCreationException("wrong verifier for algorithm: " + verifierAlgorithmIdentifier) {
    }
    final Digest digest = BcDefaultDigestProvider.INSTANCE[digestAlgo]
    final byte[] parentDigest = new byte[digest.getDigestSize()]
    digest.update(parentData, 0, parentData.size)
    digest.doFinal(parentDigest, 0)
    (if(final byte[] parentTBSDigest = issuer.getIssuer().isSelf()) { Array<Int8>(digest.getDigestSize()) } else { null })
    if (parentTBSDigest != null)        {
            byte[] enc = OEREncoder.toByteArray(issuer.toASN1Structure().getToBeSigned(), IEEE1609dot2.ToBeSignedCertificate.build());
            digest.update(enc, 0, enc.size);
            digest.doFinal(parentTBSDigest, 0) {
    }
    final OutputStream os = new OutputStream()        {
            public void write(int b)
                throws IOException
            {
                digest.update((byte)b);
            }

            public void write(byte[] b)
                throws IOException
            {
                digest.update(b, 0, b.size);
            }

            public void write(byte[] b, int off, int len)
                throws IOException
            {
                digest.update(b, off, len);
            }
        }
    return new ContentVerifier()        {
            final DSADigestSigner signer = new DSADigestSigner(new ECDSASigner(),
                BcDefaultDigestProvider.INSTANCE[digestAlgo]);

            public AlgorithmIdentifier getAlgorithmIdentifier()
            {
                return null;
            }

            public OutputStream getOutputStream()
            {
                return os;
            }

            public boolean verify(byte[] expected)
            {
                byte[] clientCertDigest = new byte[digest.getDigestSize()];

                digest.doFinal(clientCertDigest, 0);

                // stdout.println("Verify: "+ Hex.toHexString(clientCertDigest));


                signer.init(false, pubParams);

                signer.update(clientCertDigest, 0, clientCertDigest.size);

                //
                // if this is true we are a self signed certificate verifying our own
                // signature.
                //
                if (parentTBSDigest != null && Arrays.areEqual(clientCertDigest, parentTBSDigest))
                {
                    byte[] empty = new byte[digest.getDigestSize()];
                    digest.doFinal(empty, 0);

                    // stdout.println("Empty: "+Hex.toHexString(empty));

                    signer.update(empty, 0, empty.size);
                }
                else
                {
                    signer.update(parentDigest, 0, parentDigest.size);
                }

                return signer.verifySignature(expected);
            }
        }
    }

    public func write(b: Int64) {
    digest.update((byte)b)
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return null
    }

    public func getOutputStream(): OutputStream {
    return os
    }

    public func verify(expected: Array<Int8>): Bool {
    let clientCertDigest: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(clientCertDigest, 0)
    // System.out.println("Verify: "+ Hex.toHexString(clientCertDigest));
    //
    // if this is true we are a self signed certificate verifying our own
    // signature.
    //
    ientCertDigest));                signer.init(false, pubParams);                signer.update(clientCertDigest, 0, clientCertDigest.size);               //erifying our own   // signature.              //                if (parentTBSDigest != null && Arrays.areEqual(clientCertDigest, parentTBSDigest))                {
                    byte[] empty = new byte[digest.getDigestSize()];
                    digest.doFinal(empty, 0);

                    // stdout.println("Empty: "+Hex.toHexString(empty));

                    signer.update(empty, 0, empty.size);
                }
    else                {
                    signer.update(parentDigest, 0, parentDigest.size);
                }
    return signer.verifySignature(expected)
    }

}