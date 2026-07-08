from modules.wordpress_scan import run_wordpress_scan

target = "https://umw.edu.pk/"

print("=" * 55)
wp_data = run_wordpress_scan(target)

print("\nIssues Found:")
for issue in wp_data["issues"]:
    print(f"  -> {issue}")