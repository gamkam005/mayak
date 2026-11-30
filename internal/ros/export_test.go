package ros

// RunForTest — доступ к низкоуровневому run для проверки белого списка.
func RunForTest(c *Conn, cmd string, args ...string) ([]map[string]string, error) {
	return c.run(cmd, args...)
}
