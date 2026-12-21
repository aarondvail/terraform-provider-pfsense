resource "pfsense_firewall_schedule" "work_hours" {
  name        = "Work_Hours"
  description = "Weekdays 8-5, plus Christmas off"
  ranges = [
    { days_of_week = "1,2,3,4,5", start_time = "8:00", stop_time = "17:00", description = "office" },
    { months = "12,12", days = "24,25", start_time = "0:00", stop_time = "23:59", description = "holidays" },
  ]
}
