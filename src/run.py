"""Generate evidence, run the assessment, write every artifact."""

import generate
import assess

if __name__ == "__main__":
    generate.main()
    print()
    assess.main()
    print("\nWrote results/assessment.json, results/risk_register.csv, results/poam.csv")
    print("Open dashboard/index.html")
