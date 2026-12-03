package presets

import (
	"xray-proxya/internal/config"
	"xray-proxya/internal/xray"
	"xray-proxya/pkg/utils"
)

var generateMLDSA65Func = xray.GenerateMLDSA65

// RegenerateMarkedModes refreshes secrets, paths, and fingerprints for any preset with RegenFlag set.
// It mutates cfg in place and clears RegenFlag after regeneration succeeds.
// For REALITY presets (ModeVLESSVision and ModeVLESSReality), existing SNI and Dest are preserved.
func RegenerateMarkedModes(cfg *config.UserConfig) error {
	for i := range cfg.Presets {
		if !cfg.Presets[i].RegenFlag {
			continue
		}
		mode := &cfg.Presets[i]

		switch mode.Mode {
		case config.ModeVLESSVision:
			pk, pub, err := xray.GenerateX25519()
			if err != nil {
				return err
			}
			fp, err := config.GetRandomRealityFingerprint()
			if err != nil {
				return err
			}
			if mode.Settings.MLDSA65Seed != "" || mode.Settings.MLDSA65Verify != "" {
				seed, verify, err := generateMLDSA65Func()
				if err != nil {
					return err
				}
				mode.Settings.MLDSA65Seed = seed
				mode.Settings.MLDSA65Verify = verify
			}
			mode.Settings.PrivateKey = pk
			mode.Settings.PublicKey = pub
			mode.Settings.ShortID = xray.GetRandomShortID()
			mode.Fingerprint = fp

		case config.ModeVLESSReality:
			pk, pub, err := xray.GenerateX25519()
			if err != nil {
				return err
			}
			fp, err := config.GetRandomRealityFingerprint()
			if err != nil {
				return err
			}
			if mode.Settings.MLDSA65Seed != "" || mode.Settings.MLDSA65Verify != "" {
				seed, verify, err := generateMLDSA65Func()
				if err != nil {
					return err
				}
				mode.Settings.MLDSA65Seed = seed
				mode.Settings.MLDSA65Verify = verify
			}
			mode.Path = xray.GetRandomPath()
			mode.Settings.PrivateKey = pk
			mode.Settings.PublicKey = pub
			mode.Settings.ShortID = xray.GetRandomShortID()
			mode.Fingerprint = fp

		case config.ModeVLESSXHTTP:
			enc, dec, err := xray.GenerateMLKEM()
			if err != nil {
				return err
			}
			mode.Path = xray.GetRandomPath()
			mode.Settings.Password = enc
			mode.Settings.PrivateKey = dec

		case config.ModeVMessWS:
			mode.Path = xray.GetRandomPath()

		case config.ModeShadowsocksTCP:
			mode.Settings.Password = utils.GenerateRandomString(16)

		case config.ModeHysteria2:
			sni := mode.SNI
			if sni == "" {
				sni = "www.bing.com"
			}
			if err := cfg.UpdateHysteria2Credentials(mode, sni); err != nil {
				return err
			}
			mode.Settings.Password = utils.GenerateRandomString(16)
		}

		mode.RegenFlag = false
	}
	return nil
}
