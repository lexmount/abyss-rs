// Only copied into the disposable lab build. No release flag enables HTTP.
package main

func init() {
	labOrigin = func(value string) bool { return value == "http://127.0.0.1:18471" }
}
