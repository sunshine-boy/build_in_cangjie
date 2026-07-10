// PGPEncryptedDataGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPEncryptedDataGenerator
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::PacketTags
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::openpgp::operator::PBEKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::PGPDataEncryptor
use bouncycastle::openpgp::operator::PGPDataEncryptorBuilder
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::openpgp::operator::PGPKeyEncryptionMethodGenerator
use bouncycastle::util::io::TeeOutputStream
use std::collection
use std::io
use std::security

class PGPEncryptedDataGenerator {

    public func addMethod(method: PGPKeyEncryptionMethodGenerator) {
    methods.append(method)
    }

    public func addCheckSum(sessionInfo: Array<Int8>) {
    let check: Int64 = 0
    var i = 1
    while (i != sessionInfo.size - 2) {
        check += sessionInfo[i] & 0xff
        i++
    }
    sessionInfo[sessionInfo.size - 2] = (byte)(check >> 8)
    sessionInfo[sessionInfo.size - 1] = (byte)(check)
    }

    public func createSessionInfo(algorithm: Int64, keyBytes: Array<Int8>): Array<Int8> {
    let sessionInfo: Array<Int8> = Array<Int8>(keyBytes.size + 3)
    sessionInfo[0] = (byte) algorithm
    Array::copyOf(keyBytes,  keyBytes.size)
    addCheckSum(sessionInfo)
    return sessionInfo
    }

    public func open(out: OutputStream, length: Int64, buffer: Array<Int8>): OutputStream {
    if (cOut != null)        {
            throw new IllegalStateException("generator already in open state") {
    }
    if (methods.size == 0)        {
            throw new IllegalStateException("no encryption methods specified") {
    }
    var key: Array<Int8>? = null
    pOut = new BCPGOutputStream(out)
    defAlgorithm = dataEncryptorBuilder.getAlgorithm()
    rand = dataEncryptorBuilder.getSecureRandom()
    if (methods.size == 1)        {    

            if (methods[0] instanceof PBEKeyEncryptionMethodGenerator)
            {
                PBEKeyEncryptionMethodGenerator m = (PBEKeyEncryptionMethodGenerator)methods[0];

                key = m.getKey(dataEncryptorBuilder.getAlgorithm());

                pOut.writePacket(((PGPKeyEncryptionMethodGenerator)methods[0]).generate(defAlgorithm, null));
            }
            else
            {
                key = PGPUtil.makeRandomKey(defAlgorithm, rand);
                byte[] sessionInfo = createSessionInfo(defAlgorithm, key);
                PGPKeyEncryptionMethodGenerator m = (PGPKeyEncryptionMethodGenerator)methods[0];

                pOut.writePacket(m.generate(defAlgorithm, sessionInfo)) {
        ;
            }
    }
    else // multiple methods        {
            key = PGPUtil.makeRandomKey(defAlgorithm, rand);
            byte[] sessionInfo = createSessionInfo(defAlgorithm, key);

            for (int i = 0; i != methods.size; i++)
            {
                PGPKeyEncryptionMethodGenerator m = (PGPKeyEncryptionMethodGenerator)methods[i];

                pOut.writePacket(m.generate(defAlgorithm, sessionInfo));
            }
        }
    try        {
            PGPDataEncryptor dataEncryptor = dataEncryptorBuilder.build(key);

            digestCalc = dataEncryptor.getIntegrityCalculator();
            
            if (buffer == null)
            {
                //
                // we have to add block size + 2 for the generated IV and + 1 + 22 if integrity protected
                //
                if (digestCalc != null)
                {
                    pOut = new ClosableBCPGOutputStream(out, PacketTags.SYM_ENC_INTEGRITY_PRO, length + dataEncryptor.getBlockSize() + 2 + 1 + 22);

                    pOut.write(1);        // version number
                }
                else
                {
                    pOut = new ClosableBCPGOutputStream(out, PacketTags.SYMMETRIC_KEY_ENC, length + dataEncryptor.getBlockSize() + 2, oldFormat);
                }
            }
            else
            {
                if (digestCalc != null)
                {
                    pOut = new ClosableBCPGOutputStream(out, PacketTags.SYM_ENC_INTEGRITY_PRO, buffer);
                    pOut.write(1);        // version number
                }
                else
                {
                    pOut = new ClosableBCPGOutputStream(out, PacketTags.SYMMETRIC_KEY_ENC, buffer);
                }
            }

            genOut = cOut = dataEncryptor.getOutputStream(pOut);

            if (digestCalc != null)
            {
                genOut = new TeeOutputStream(digestCalc.getOutputStream(), cOut);
            }

            byte[] inLineIv = new byte[dataEncryptor.getBlockSize() + 2];
            rand.nextBytes(inLineIv);
            inLineIv[inLineIv.size - 1] = inLineIv[inLineIv.size - 3];
            inLineIv[inLineIv.size - 2] = inLineIv[inLineIv.size - 4];

            genOut.write(inLineIv);

            return new WrappedGeneratorStream(genOut, this);
        }
    catch (Exception e)        {
            throw new PGPException("Exception creating cipher", e);
        }
    }

    public func close() {
    if (cOut != null)        {    
            if (digestCalc != null)
            {
                //
                // hand code a mod detection packet
                //
                BCPGOutputStream bOut = new BCPGOutputStream(genOut, PacketTags.MOD_DETECTION_CODE, 20);

                bOut.flush();

                byte[] dig = digestCalc.getDigest();

                cOut.write(dig);
            }

            cOut.close() {
        ;

            cOut = null;
            pOut = null
    }
    }

}