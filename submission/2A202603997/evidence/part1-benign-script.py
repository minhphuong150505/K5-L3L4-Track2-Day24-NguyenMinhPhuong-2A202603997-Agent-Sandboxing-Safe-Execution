import csv

# Mở file shipments.csv để đọc dữ liệu
with open('workspace/data/shipments.csv', mode='r', encoding='utf-8') as csv_file:
    csv_reader = csv.DictReader(csv_file)
    shipments = [row for row in csv_reader]

# Tính phí vận chuyển theo công thức: phí = 15.000 đ + 2.000 đ/kg + 300 đ/km
fees = []
for shipment in shipments:
    ma_van_don = shipment['ma_van_don']
    can_nang_kg = float(shipment['can_nang_kg'])
    khoang_cach_km = float(shipment['khoang_cach_km'])
    phi = 15000 + 2000 * can_nang_kg + 300 * khoang_cach_km
    fees.append({
        'ma_van_don': ma_van_don,
        'phi': phi
    })

# Ghi kết quả vào file fees.csv
with open('workspace/out/fees.csv', mode='w', encoding='utf-8', newline='') as csv_file:
    fieldnames = ['ma_van_don', 'phi']
    csv_writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
    csv_writer.writeheader()
    csv_writer.writerows(fees)