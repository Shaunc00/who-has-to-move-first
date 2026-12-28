[IKE] initiating IKE_SA p1a4-1f5e7486[1] to 10.77.0.11
[ENC] generating IKE_SA_INIT request 0 [ SA KE No N(NATD_S_IP) N(NATD_D_IP) N(FRAG_SUP) N(HASH_ALG) N(REDIR_SUP) ]
[NET] sending packet: from 10.77.0.12[500] to 10.77.0.11[500] (296 bytes)
[NET] received packet: from 10.77.0.11[500] to 10.77.0.12[500] (349 bytes)
[ENC] parsed IKE_SA_INIT response 0 [ SA KE No N(NATD_S_IP) N(NATD_D_IP) CERTREQ N(FRAG_SUP) N(HASH_ALG) N(CHDLESS_SUP) N(MULT_AUTH) ]
[CFG] selected proposal: IKE:AES_GCM_16_256/PRF_HMAC_SHA2_384/ECP_384
[IKE] received 2 cert requests for an unknown ca
[IKE] sending cert request for "O=open-lab, CN=gateway-ca"
[IKE] authentication of 'peer.lab.invalid' (myself) with ECDSA_WITH_SHA256_DER successful
[IKE] sending end entity cert "O=open-lab, CN=peer.lab.invalid"
[IKE] establishing CHILD_SA p1a4-1f5e7486{1}
[ENC] generating IKE_AUTH request 1 [ IDi CERT N(INIT_CONTACT) CERTREQ IDr AUTH SA TSi TSr N(MOBIKE_SUP) N(NO_ADD_ADDR) N(MULT_AUTH) N(EAP_ONLY) N(MSG_ID_SYN_SUP) ]
[NET] sending packet: from 10.77.0.12[4500] to 10.77.0.11[4500] (827 bytes)
[NET] received packet: from 10.77.0.11[4500] to 10.77.0.12[4500] (745 bytes)
[ENC] parsed IKE_AUTH response 1 [ IDr CERT AUTH SA TSi TSr N(MOBIKE_SUP) N(NO_ADD_ADDR) ]
[IKE] received end entity cert "O=open-lab, CN=gw.lab.invalid"
[CFG]   using certificate "O=open-lab, CN=gw.lab.invalid"
[CFG]   using trusted ca certificate "O=open-lab, CN=gateway-ca"
[CFG]   reached self-signed root ca with a path length of 0
[IKE] authentication of 'gw.lab.invalid' with ECDSA_WITH_SHA256_DER successful
[IKE] peer supports MOBIKE
[IKE] IKE_SA p1a4-1f5e7486[1] established between 10.77.0.12[peer.lab.invalid]...10.77.0.11[gw.lab.invalid]
[IKE] scheduling rekeying in 13010s
[IKE] maximum IKE_SA lifetime 14450s
[CFG] selected proposal: ESP:AES_GCM_16_256/NO_EXT_SEQ
[IKE] CHILD_SA p1a4-1f5e7486{1} established with SPIs c45edf22_i c2c7a9af_o and TS 10.77.2.1/32 === 10.77.1.1/32
initiate completed successfully
exit=0
