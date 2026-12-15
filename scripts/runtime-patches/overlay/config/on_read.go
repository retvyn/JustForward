package config

func OnRead(f func(c *Config)) {
	globalMux.RLock()
	defer globalMux.RUnlock()

	if global != nil {
		f(global)
	}
}
