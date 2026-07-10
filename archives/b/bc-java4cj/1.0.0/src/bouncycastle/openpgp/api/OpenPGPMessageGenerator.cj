// OpenPGPMessageGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPMessageGenerator
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::AEADAlgorithmTags
use bouncycastle::bcpg::ArmoredOutputStream
use bouncycastle::bcpg::CompressionAlgorithmTags
use bouncycastle::bcpg::KeyIdentifier
use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::sig::PreferredAEADCiphersuites
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::openpgp::PGPCompressedDataGenerator
use bouncycastle::openpgp::PGPEncryptedDataGenerator
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPLiteralData
use bouncycastle::openpgp::PGPLiteralDataGenerator
use bouncycastle::openpgp::PGPOnePassSignature
use bouncycastle::openpgp::PGPPadding
use bouncycastle::openpgp::PGPSignatureGenerator
use bouncycastle::openpgp::api::exception::InvalidEncryptionKeyException
use bouncycastle::openpgp::operator::PBEKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::PGPDataEncryptorBuilder
use bouncycastle::openpgp::operator::PublicKeyKeyEncryptionMethodGenerator
use std::collection
use std::io

class can {

    public func addEncryptionCertificate(recipientCertificate: OpenPGPCertificate): OpenPGPMessageGenerator {
    return addEncryptionCertificate(recipientCertificate, false)
    }

    public func addEncryptionPassphrase(passphrase: Array<Rune>): OpenPGPMessageGenerator {
    messagePassphrases.append(passphrase)
    return this
    }

    public func setArmored(armored: Bool): OpenPGPMessageGenerator {
    this.isArmored = armored
    return this
    }

    public func setAllowPadding(allowPadding: Bool): OpenPGPMessageGenerator {
    this.isAllowPadding = allowPadding
    return this
    }

    public func setFileMetadata(file: File): OpenPGPMessageGenerator {
    this.filename = file.name
    this.fileModificationDate = new Date(file.lastModified())
    this.format = PGPLiteralData.BINARY
    return this
    }

    public func setSessionKeyExtractionCallback(callback: PGPEncryptedDataGenerator.SessionKeyExtractionCallback): OpenPGPMessageGenerator {
    this.sessionKeyExtractionCallback = callback
    return this
    }

    public func open(out: OutputStream): OpenPGPMessageOutputStream {
    OpenPGPMessageOutputStream.Builder streamBuilder = OpenPGPMessageOutputStream.builder()
    applyOptionalAsciiArmor(streamBuilder)
    applyOptionalEncryption(streamBuilder, sessionKeyExtractionCallback)
    applySignatures(streamBuilder)
    applyOptionalCompression(streamBuilder)
    applyLiteralDataWrap(streamBuilder)
    return streamBuilder.build(out)
    }

    public func applyOptionalAsciiArmor(builder: OpenPGPMessageOutputStream.Builder) {
    if (isArmored)        {
            builder.armor(armorStreamFactory) {
    }
    }

    public func applyOptionalEncryption(builder: OpenPGPMessageOutputStream.Builder, sessionKeyExtractionCallback: PGPEncryptedDataGenerator.SessionKeyExtractionCallback) {
    let encryption: MessageEncryptionMechanism = encryptionNegotiator.negotiateEncryption(this)
    if (!encryption.isEncrypted()) {
        return ; // No encryption
    }
    let encBuilder: PGPDataEncryptorBuilder = implementation.pgpDataEncryptorBuilder(            encryption.getSymmetricKeyAlgorithm())
    // Specify container type for the plaintext
    plaintext        switch (encryption.getMode())        {
        case SEIPDv1:
            encBuilder.setWithIntegrityPacket(true);
            break;

        case SEIPDv2:
            encBuilder.setWithAEAD(encryption.getAeadAlgorithm(), 6);
            encBuilder.setUseV6AEAD();
            break;

        case LIBREPGP_OED:
            encBuilder.setWithAEAD(encryption.getAeadAlgorithm(), 6);
            encBuilder.setUseV5AEAD();
            break;
        }
    final PGPEncryptedDataGenerator encGen = new PGPEncryptedDataGenerator(encBuilder)
    // For sake of interoperability and simplicity, we always use a dedicated session key for message encryption
    //  even if only a single PBE encryption method was added and S2K result could be used as session-key directly.
    cryptionirectly.        encGen.setForceSessionKey(true)
    encGen.setSessionKeyExtractionCallback(sessionKeyExtractionCallback)
    // Setup asymmetric message encryption
    ncryption        for (OpenPGPCertificate.OpenPGPComponentKey encryptionSubkey : encryptionKeys)        {
            PublicKeyKeyEncryptionMethodGenerator method = implementation.publicKeyKeyEncryptionMethodGenerator(
                encryptionSubkey.getPGPPublicKey());
            // optionally mark recipient as anonymous
            method.setUseWildcardRecipient(anonymousRecipients.contains(encryptionSubkey.getKeyIdentifier()));
            encGen.addMethod(method);
        }
    // Setup symmetric (password-based) message encryption
    ncryption        for (char[] passphrase : messagePassphrases)        {
            PBEKeyEncryptionMethodGenerator skeskGen;
            switch (encryption.getMode())
            {
            case SEIPDv1:
            case LIBREPGP_OED:
                // "v4" and LibrePGP use symmetric-key encrypted session key packets version 4 (SKESKv4)
                skeskGen = implementation.pbeKeyEncryptionMethodGenerator(passphrase);
                break;

            case SEIPDv2:
                // v6 uses symmetric-key encrypted session key packets version 6 (SKESKv6) using AEAD
                skeskGen = implementation.pbeKeyEncryptionMethodGenerator(
                    passphrase, S2K.Argon2Params.memoryConstrainedParameters());
                break;
            default:
                continue;
            }

            skeskGen.setSecureRandom(CryptoServicesRegistrar.getSecureRandom()); // Prevent NPE
            encGen.addMethod(skeskGen);
        }
    // Finally apply encryption
    ncryption        builder.encrypt(new OpenPGPMessageOutputStream.OutputStreamFactory()        {
            @Override
            public OutputStream get(OutputStream o)
                throws PGPException, IOException
            {
                try
                {
                    return encGen.open(o, new byte[BUFFER_SIZE]);
                }
                catch (IOException e)
                {
                    throw new PGPException("Could not open encryptor OutputStream", e);
                }
            }
        }
    )
    // Optionally, append a padding packet as the last packet inside the SEIPDv2 packet.
    2 packet.        if (encryption.getMode() == EncryptedDataPacketType.SEIPDv2 && isAllowPadding)        {
            builder.padding(new OpenPGPMessageOutputStream.OutputStreamFactory()
            {
                @Override
                public OutputStream get(OutputStream o)
                {
                    return new OpenPGPMessageOutputStream.PaddingPacketAppenderOutputStream(o, new OpenPGPMessageOutputStream.PaddingPacketFactory()
                    {
                        @Override
                        public PGPPadding providePaddingPacket()
                        {
                            return new PGPPadding();
                        }
                    });
                }
            });
        }
    }

    public func get(o: OutputStream): OutputStream {
    try                {
                    return encGen.open(o, new byte[BUFFER_SIZE]);
                }
    catch (IOException e)                {
                    throw new PGPException("Could not open encryptor OutputStream", e);
                }
    }

    public func providePaddingPacket(): PGPPadding {
    return PGPPadding()
    }

    public func applySignatures(builder: OpenPGPMessageOutputStream.Builder) {
    builder.sign(new OpenPGPMessageOutputStream.OutputStreamFactory()        {
            @Override
            public OutputStream get(OutputStream o)
                throws PGPException, IOException
            {
                addSignToGenerator();

                // One-Pass-Signatures
                Iterator<PGPSignatureGenerator> sigGens = signatureGenerators.iterator();
                while (sigGens.hasNext())
                {
                    PGPSignatureGenerator gen = sigGens.next();
                    PGPOnePassSignature ops = gen.generateOnePassVersion(sigGens.hasNext());
                    ops.encode(o);
                }

                return new OpenPGPMessageOutputStream.SignatureGeneratorOutputStream(o, signatureGenerators);
            }
        }
    )
    }

    public func applyOptionalCompression(builder: OpenPGPMessageOutputStream.Builder) {
    let compressionAlgorithm: Int64 = compressionNegotiator.negotiateCompression(this, policy)
    if (compressionAlgorithm == CompressionAlgorithmTags.UNCOMPRESSED) {
        return ; // Uncompressed
    }
    final PGPCompressedDataGenerator compGen = new PGPCompressedDataGenerator(compressionAlgorithm)
    builder.compress(new OpenPGPMessageOutputStream.OutputStreamFactory()        {
            @Override
            public OutputStream get(OutputStream o)
                throws PGPException, IOException
            {
                try
                {
                    return compGen.open(o, new byte[BUFFER_SIZE]);
                }
                catch (IOException e)
                {
                    throw new PGPException("Could not apply compression", e);
                }
            }
        }
    )
    }

    public func applyLiteralDataWrap(builder: OpenPGPMessageOutputStream.Builder) {
    final PGPLiteralDataGenerator litGen = new PGPLiteralDataGenerator()
    builder.literalData(new OpenPGPMessageOutputStream.OutputStreamFactory()        {
            @Override
            public OutputStream get(final OutputStream o)
                throws PGPException, IOException
            {
                try
                {
                    return litGen.open(o,
                        format,
                        filename != null ? filename : "",
                        fileModificationDate != null ? fileModificationDate : PGPLiteralData.NOW,
                        new byte[BUFFER_SIZE]);
                }
                catch (IOException e)
                {
                    throw new PGPException("Could not apply literal data wrapping", e);
                }
            }
        }
    )
    }

    public func select(certificate: OpenPGPCertificate, policy: OpenPGPPolicy): OpenPGPCertificate.OpenPGPComponentKey {
    let result: OpenPGPCertificate.OpenPGPComponentKey = ArrayList()
    while (it.hasNext()) {
        if (policy.isAcceptablePublicKey(key.getPGPPublicKey()))                {
                    result.add(key) {
        }
        )            {
                OpenPGPCertificate.OpenPGPComponentKey key = it.next(
    }
    return result
    }

    public func negotiateEncryption(configuration: OpenPGPMessageGenerator): MessageEncryptionMechanism {
    return MessageEncryptionMechanism.aead(SymmetricKeyAlgorithmTags.AES_256, AEADAlgorithmTags.OCB)
    }

    public func negotiateCompression(configuration: OpenPGPMessageGenerator, policy: OpenPGPPolicy): Int64 {
    return CompressionAlgorithmTags.UNCOMPRESSED
    }

    public func setPasswordBasedEncryptionNegotiator(pbeNegotiator: OpenPGPEncryptionNegotiator): OpenPGPMessageGenerator {
    if (pbeNegotiator == null)        {
            throw new NullPointerException() {
    }
    this.passwordBasedEncryptionNegotiator = pbeNegotiator
    return this
    }

    public func setPublicKeyBasedEncryptionNegotiator(pkbeNegotiator: OpenPGPEncryptionNegotiator): OpenPGPMessageGenerator {
    if (pkbeNegotiator == null)        {
            throw new NullPointerException() {
    }
    this.publicKeyBasedEncryptionNegotiator = pkbeNegotiator
    return this
    }

    public func setEncryptionKeySelector(encryptionKeySelector: SubkeySelector): OpenPGPMessageGenerator {
    if (encryptionKeySelector == null)        {
            throw new NullPointerException() {
    }
    this.encryptionKeySelector = encryptionKeySelector
    return this
    }

    public func setCompressionNegotiator(compressionNegotiator: CompressionNegotiator): OpenPGPMessageGenerator {
    if (compressionNegotiator == null)        {
            throw new NullPointerException() {
    }
    this.compressionNegotiator = compressionNegotiator
    return this
    }

    public func setArmorStreamFactory(factory: ArmoredOutputStreamFactory): OpenPGPMessageGenerator {
    if (factory == null)        {
            throw new NullPointerException() {
    }
    this.armorStreamFactory = factory
    return this
    }

}