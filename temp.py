x = str("  domein.com.  ").strip().rstrip(".")

print('-' + x + '-')


domain = 'https://www.detik.com'
domain = domain.split("://")[-1]
print(domain)