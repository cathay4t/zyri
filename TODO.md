## Known Issues

- `wifi connect` has no PHY selector. With multiple Wi-Fi PHYs it creates the
  profile on the first Wi-Fi PHY in the observed snapshot.
- Running-state Wi-Fi `generation`, `rx-bitrate-mb`, and `tx-bitrate-mb` are
  not populated.

## Event Switch Remaining Work

- [ ] Add an IPsec/XFRM worker and supervise it through the event switch. The
      current `zyri_netconf::ipsec` module is only a placeholder, so the
      IKEv2/XFRM ownership model still needs a product decision. MACsec is
      already supervised by its own switch endpoint with generation-fenced
      result events.
