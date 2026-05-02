{-# LANGUAGE DerivingVia #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE StandaloneKindSignatures #-}
{-# LANGUAGE TypeApplications #-}

module Cardano.Crypto.Signing.SigningKey (
  SigningKey (..),
  toVerification,
  encCBORXPrv,
  decCBORXPrv,
  toCBORXPrv,
  fromCBORXPrv,
) where

import Cardano.Crypto.Signing.VerificationKey (VerificationKey (..), shortVerificationKeyHexF)
import qualified Cardano.Crypto.Wallet as CC
import Cardano.Ledger.Binary (
  DecCBOR (..),
  Decoder,
  DecoderError (..),
  EncCBOR (..),
  Encoding,
  FromCBOR (..),
  ToCBOR (..),
  cborError,
  fromByronCBOR,
  toByronCBOR,
 )
import qualified Cardano.Ledger.Binary.Plain as Plain
import Cardano.Prelude hiding (cborError)
import Formatting (bprint)
import Formatting.Buildable
import qualified GHC.Show
import NoThunks.Class (InspectHeap (..), NoThunks (..))

toCborXPrvError :: Either CC.XPrvError a -> Decoder s a
toCborXPrvError = either
  (\err -> cborError $ DecoderErrorCustom "XPrv" (show err))
  pure

toPlainXPrvError :: Either CC.XPrvError a -> Plain.Decoder s a
toPlainXPrvError = either (panic . show) pure

-- | Wrapper around 'CC.XPrv'.
type SigningKey :: Type
newtype SigningKey = SigningKey
  { unSigningKey :: CC.XPrv
  }
  deriving newtype (NFData)
  deriving (NoThunks) via InspectHeap CC.XPrv

-- Note that there is deliberately no Eq instance. The cardano-crypto library
-- does not define one for XPrv.

-- Note that there is deliberately no Ord instance. The crypto libraries
-- encourage using key /hashes/ not keys for things like sets, map etc.

-- | Generate a verification key from a signing key. Fast (it just drops some bytes
-- off the signing key).
toVerification :: SigningKey -> VerificationKey
toVerification (SigningKey k) = VerificationKey (CC.toXPub k)

instance Show SigningKey where
  show sk = "<signing of " ++ show (toVerification sk) ++ ">"

instance Buildable SigningKey where
  build = bprint ("sec:" . shortVerificationKeyHexF) . toVerification

encCBORXPrv :: CC.XPrv -> Encoding
encCBORXPrv a = encCBOR $ CC.unXPrv a

decCBORXPrv :: Decoder s CC.XPrv
decCBORXPrv = toCborXPrvError . CC.xprv =<< decCBOR @ByteString

toCBORXPrv :: CC.XPrv -> Plain.Encoding
toCBORXPrv a = toCBOR $ CC.unXPrv a

fromCBORXPrv :: Plain.Decoder s CC.XPrv
fromCBORXPrv = toPlainXPrvError . CC.xprv =<< fromCBOR @ByteString

instance ToCBOR SigningKey where
  toCBOR = toByronCBOR

instance FromCBOR SigningKey where
  fromCBOR = fromByronCBOR

instance EncCBOR SigningKey where
  encCBOR (SigningKey a) = encCBORXPrv a

instance DecCBOR SigningKey where
  decCBOR = fmap SigningKey decCBORXPrv
