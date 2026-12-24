package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

const banner = `
███╗   ███╗ ██████╗██████╗       ██╗  ██╗██╗   ██╗███╗   ██╗████████╗██████╗ ██████╗
████╗ ████║██╔════╝██╔══██╗      ██║  ██║██║   ██║████╗  ██║╚══██╔══╝╚════██╗██╔══██╗
██╔████╔██║██║     ██████╔╝█████╗███████║██║   ██║██╔██╗ ██║   ██║    █████╔╝██████╔╝
██║╚██╔╝██║██║     ██╔═══╝ ╚════╝██╔══██║██║   ██║██║╚██╗██║   ██║    ╚═══██╗██╔══██╗
██║ ╚═╝ ██║╚██████╗██║           ██║  ██║╚██████╔╝██║ ╚████║   ██║   ██████╔╝██║  ██║
╚═╝     ╚═╝ ╚═════╝╚═╝           ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚═════╝ ╚═╝  ╚═╝`

func cmdMenu() int {
	red, cyan, reset, green, yellow, magenta := "\033[31m\033[1m", "\033[36m\033[1m", "\033[0m", "\033[32m\033[1m", "\033[33m\033[1m", "\033[35m\033[1m"
	fmt.Println(red + banner + reset)
	fmt.Printf("\n  MCP-HUNT3R  %sv%s%s\n", cyan, version, reset)
	fmt.Println(green + "  Coded by Juraij Sadaqat (Dr4g0n J)" + reset)
	fmt.Println(magenta + "  github: https://github.com/juraijmughal378-png/mcp-hunt3r" + reset)
	fmt.Println(cyan + "  For authorised security assessments only." + reset)
	fmt.Println(yellow + "\nSelect an option:" + reset)
	fmt.Println(cyan + "[1] Scan MCP config              [5] Toxic-flow analysis" + reset)
	fmt.Println(cyan + "[2] Discover MCP configs         [6] Supply-chain check" + reset)
	fmt.Println(cyan + "[3] Probe live server            [7] Source-code scan" + reset)
	fmt.Println(cyan + "[4] Fix config (diff-first)      [8] About" + reset)
	fmt.Println(cyan + "[0] Exit" + reset)
	fmt.Print("\nEnter your choice: ")
	r := bufio.NewReader(os.Stdin)
	choice, _ := r.ReadString('\n')
	choice = strings.TrimSpace(choice)
	ask := func(prompt string) string {
		fmt.Print(prompt)
		s, _ := r.ReadString('\n')
		return strings.TrimSpace(s)
	}
	switch choice {
	case "1":
		return cmdScanV2([]string{ask("Config path: ")})
	case "2":
		return cmdDiscover()
	case "3":
		return cmdProbeV2([]string{ask("Config path: ")})
	case "4":
		return cmdFix([]string{ask("Config path: ")})
	case "5":
		return cmdToxicFlow([]string{ask("Config path: ")})
	case "6":
		return cmdSupplyChain([]string{ask("Config path: ")})
	case "7":
		return cmdSourceScan([]string{ask("Source dir: ")})
	case "8":
		fmt.Println("MCP-HUNT3R v" + version + " — verification-first MCP security scanner.")
		fmt.Println("Hunt the monsters, become the dragon.")
		return 0
	case "0":
		return 0
	default:
		fmt.Println("Invalid choice. Please enter between 1 to 8 (0 to exit).")
		return 1
	}
}
