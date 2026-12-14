from Crypto.Signature import pkcs1_15, pss
import Crypto.Signature.pkcs1_15

sig1 = pkcs1_15.new(key).sign(h)
sig2 = pss.new(key).sign(h)
