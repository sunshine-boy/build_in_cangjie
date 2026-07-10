// PGPOnePassSignature.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPOnePassSignature
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::bcpg::OnePassSignaturePacket
use bouncycastle::openpgp::operator::PGPContentVerifier
use bouncycastle::openpgp::operator::PGPContentVerifierBuilder
use bouncycastle::openpgp::operator::PGPContentVerifierBuilderProvider
use std::io

class PGPOnePassSignature {

    public func init(verifierBuilderProvider: PGPContentVerifierBuilderProvider, pubKey: PGPPublicKey) {
    let verifierBuilder: PGPContentVerifierBuilder = verifierBuilderProvider[sigPack.getKeyAlgorithm(], sigPack.getHashAlgorithm())
    verifier = verifierBuilder.build(pubKey)
    lastb = 0
    sigOut = verifier.getOutputStream()
    }

    public func update(b: Int8) {
    if (signatureType == PGPSignature.CANONICAL_TEXT_DOCUMENT)        {
            if (b == '\r')
            {
                byteUpdate((byte)'\r');
                byteUpdate((byte)'\n');
            }
            else if (b == '\n')
            {
                if (lastb != '\r')
                {
                    byteUpdate((byte)'\r');
                    byteUpdate((byte)'\n');
                }
            }
            else
            {
                byteUpdate(b) {
        ;
            }

            lastb = b
    }
    else        {
            byteUpdate(b);
        }
    }

    public func byteUpdate(b: Int8) {
    try        {
            sigOut.write(b);
        }
    catch (IOException e)        {
            throw new PGPSignatureException(e.getMessage(), e);
        }
    }

    public func blockUpdate(block: Array<Int8>, off: Int64, len: Int64) {
    try        {
            sigOut.write(block, off, len);
        }
    catch (IOException e)        {
            throw new PGPSignatureException(e.getMessage(), e);
        }
    }

    public func verify(pgpSig: PGPSignature): Bool {
    try        {
            sigOut.write(pgpSig.getSignatureTrailer());

            sigOut.close();
        }
    catch (IOException e)        {
            throw new PGPException("unable to add trailer: " + e.getMessage(), e);
        }
    return verifier.verify(pgpSig.getSignature())
    }

    public func getKeyID(): Int64 {
    return sigPack.getKeyID()
    }

    public func getSignatureType(): Int64 {
    return sigPack.getSignatureType()
    }

    public func getHashAlgorithm(): Int64 {
    return sigPack.getHashAlgorithm()
    }

    public func getKeyAlgorithm(): Int64 {
    return sigPack.getKeyAlgorithm()
    }

    public func getEncoded(): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    this.encode(bOut)
    return bOut.toByteArray()
    }

    public func encode(outStream: OutputStream) {
    BCPGOutputStream.wrap(outStream).writePacket(sigPack)
    }

}