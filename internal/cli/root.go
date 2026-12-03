package cli

import (
	"fmt"
	"os"

	"cloudattack-community/internal/formatter"
)

func Execute() int {
	if len(os.Args) < 2 {
		printHelp()
		return 2
	}

	switch os.Args[1] {
	case "scan":
		return runScan(os.Args[2:])
	case "version":
		runVersion()
		return 0
	case "baseline":
		return runBaseline(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "Unknown command:", formatter.SanitizeText(os.Args[1]))
		printHelp()
		return 2
	}
}

func printHelp() {
	fmt.Println("=== CloudAttack Community Edition ===")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  cloudattack scan --input <file>")
	fmt.Println("  cloudattack scan --terraform-plan <file>")
	fmt.Println("  cloudattack scan --input <file> [--format text|json|sarif] [--fail-on <severity>] [provenance flags]")
	fmt.Println("  cloudattack scan --input <file> [--mode report-only|new-or-changed|all] [--minimum-severity <severity>]")
	fmt.Println("  cloudattack baseline create --from-report <json-report> --output <baseline-file>")
	fmt.Println("  cloudattack version")
	fmt.Println()
}
