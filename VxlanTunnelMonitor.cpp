// VXLAN Tunnel Liveness Monitor for Arista EOS
//
// Passively monitors VXLAN tunnel health by correlating:
//   1. Vxlan1 interface oper status
//   2. Real-time EVPN remote MAC events
//   3. Periodic eAPI queries (show vxlan vtep, show vxlan address-table)
//
// Build:
//   g++ -std=c++17 -o VxlanTunnelMonitor VxlanTunnelMonitor.cpp \
//       -leos -ljansson
//
// Install on EOS:
//   configure
//   daemon VxlanTunnelMonitor
//      exec /mnt/flash/VxlanTunnelMonitor
//      option poll_interval value 30
//      no shutdown

#include <eos/agent.h>
#include <eos/eapi.h>
#include <eos/intf.h>
#include <eos/mac_table.h>
#include <eos/sdk.h>
#include <eos/timer.h>
#include <eos/tracing.h>

#include <jansson.h>

#include <chrono>
#include <cstdio>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
#include <vector>

static const char * AGENT_NAME = "VxlanTunnelMonitor";

enum class VtepHealth { UNKNOWN, UP, DEGRADED, DOWN };

static const char * health_str(VtepHealth h) {
   switch (h) {
      case VtepHealth::UNKNOWN:  return "UNKNOWN";
      case VtepHealth::UP:       return "UP";
      case VtepHealth::DEGRADED: return "DEGRADED";
      case VtepHealth::DOWN:     return "DOWN";
   }
   return "UNKNOWN";
}

using MacLookup = std::pair<int, std::string>;  // (vlan_id, mac_addr)

struct VtepInfo {
   std::string vtep_ip;
   VtepHealth health;
   int mac_count;
   int prev_mac_count;
   double last_activity_time;
   double first_seen_time;
   int consecutive_absent;
   std::set<MacLookup> mac_addresses;

   VtepInfo()
      : health(VtepHealth::UNKNOWN), mac_count(0), prev_mac_count(0),
        last_activity_time(0), first_seen_time(0), consecutive_absent(0) {}

   explicit VtepInfo(const std::string & ip, double now)
      : vtep_ip(ip), health(VtepHealth::UNKNOWN), mac_count(0),
        prev_mac_count(0), last_activity_time(now), first_seen_time(now),
        consecutive_absent(0) {}
};

struct AgentConfig {
   double poll_interval = 30.0;
   double down_threshold = 120.0;
   double degraded_threshold = 60.0;
   int min_mac_count = 1;
   int absent_cycles_down = 3;
};


class VxlanTunnelMonitor : public eos::agent_handler,
                           public eos::intf_handler,
                           public eos::mac_table_handler,
                           public eos::timeout_handler {
 public:
   explicit VxlanTunnelMonitor(eos::sdk & sdk)
         : eos::agent_handler(sdk.get_agent_mgr()),
           eos::intf_handler(sdk.get_intf_mgr()),
           eos::mac_table_handler(sdk.get_mac_table_mgr()),
           eos::timeout_handler(sdk.get_timeout_mgr()),
           intf_mgr_(sdk.get_intf_mgr()),
           mac_table_mgr_(sdk.get_mac_table_mgr()),
           eapi_mgr_(sdk.get_eapi_mgr()),
           t(AGENT_NAME),
           vxlan1_("Vxlan1"),
           vxlan1_oper_up_(false) {
      t.trace0("Agent constructed");
   }

   // -- AgentHandler --

   void on_initialized() override {
      t.trace0("%s initialized", AGENT_NAME);
      load_config();

      if (intf_mgr_->exists(vxlan1_)) {
         vxlan1_oper_up_ =
            (intf_mgr_->oper_status(vxlan1_) == eos::INTF_OPER_UP);
      }
      watch_intf(vxlan1_, true);
      watch_all_mac_entries(true);

      run_health_check();
      publish_status();

      timeout_time_is(eos::now() + config_.poll_interval);
      get_agent_mgr()->status_set("agent_status", "running");
   }

   void on_agent_option(std::string const & name,
                        std::string const & value) override {
      t.trace3("Option changed: %s=%s", name.c_str(), value.c_str());
      load_config();
   }

   void on_agent_enabled(bool enabled) override {
      if (!enabled) {
         t.trace0("Shutting down");
         watch_all_mac_entries(false);
         watch_intf(vxlan1_, false);
         timeout_time_is(eos::never);
         clear_all_status();
         get_agent_mgr()->agent_shutdown_complete_is(true);
      }
   }

   // -- IntfHandler --

   void on_oper_status(eos::intf_id_t intf_id,
                       eos::oper_status_t status) override {
      if (intf_id != vxlan1_) return;

      bool was_up = vxlan1_oper_up_;
      vxlan1_oper_up_ = (status == eos::INTF_OPER_UP);
      t.trace0("Vxlan1 oper status: %s", vxlan1_oper_up_ ? "UP" : "DOWN");

      if (was_up && !vxlan1_oper_up_) {
         double now = monotonic_now();
         for (auto & kv : vteps_) {
            transition_vtep(kv.second, VtepHealth::DOWN,
                            "Vxlan1 interface down", now);
         }
         publish_status();
      } else if (!was_up && vxlan1_oper_up_) {
         run_health_check();
         publish_status();
      }
   }

   // -- MacTableHandler --

   void on_mac_entry_set(eos::mac_entry_t const & entry) override {
      auto mac_key = entry.mac_key();
      auto entry_type = mac_table_mgr_->type(mac_key);
      if (!is_evpn_remote(entry_type)) return;

      int vlan_id = static_cast<int>(mac_key.vlan_id());
      std::string mac_addr = mac_key.eth_addr().to_string();
      MacLookup lookup(vlan_id, mac_addr);

      auto it = mac_to_vtep_.find(lookup);
      if (it != mac_to_vtep_.end()) {
         auto vit = vteps_.find(it->second);
         if (vit != vteps_.end()) {
            vit->second.last_activity_time = monotonic_now();
            vit->second.mac_addresses.insert(lookup);
         }
      }
   }

   void on_mac_entry_del(eos::mac_key_t const & mac_key) override {
      int vlan_id = static_cast<int>(mac_key.vlan_id());
      std::string mac_addr = mac_key.eth_addr().to_string();
      MacLookup lookup(vlan_id, mac_addr);

      auto it = mac_to_vtep_.find(lookup);
      if (it != mac_to_vtep_.end()) {
         auto vit = vteps_.find(it->second);
         if (vit != vteps_.end()) {
            vit->second.last_activity_time = monotonic_now();
            vit->second.mac_addresses.erase(lookup);
         }
      }
   }

   // -- TimeoutHandler --

   void on_timeout() override {
      try {
         run_health_check();
         publish_status();
      } catch (std::exception const & e) {
         t.trace0("Health check error: %s", e.what());
      } catch (...) {
         t.trace0("Health check error: unknown exception");
      }
      timeout_time_is(eos::now() + config_.poll_interval);
   }

 private:

   // -- Configuration --

   void load_config() {
      config_.poll_interval = opt_double("poll_interval", 30.0);
      config_.down_threshold = opt_double("down_threshold", 120.0);
      config_.degraded_threshold = opt_double("degraded_threshold", 60.0);
      config_.min_mac_count = opt_int("min_mac_count", 1);
      config_.absent_cycles_down = opt_int("absent_cycles_down", 3);

      if (config_.degraded_threshold >= config_.down_threshold) {
         config_.degraded_threshold = config_.down_threshold * 0.5;
         t.trace0("degraded_threshold >= down_threshold, adjusted to %.1f",
                  config_.degraded_threshold);
      }

      t.trace3("Config: poll=%.0fs degraded=%.0fs down=%.0fs "
               "min_mac=%d absent=%d",
               config_.poll_interval, config_.degraded_threshold,
               config_.down_threshold, config_.min_mac_count,
               config_.absent_cycles_down);
   }

   double opt_double(const char * name, double def) {
      std::string val = get_agent_mgr()->agent_option(name);
      if (val.empty()) return def;
      try { return std::stod(val); }
      catch (...) {
         t.trace0("Invalid %s: %s", name, val.c_str());
         return def;
      }
   }

   int opt_int(const char * name, int def) {
      std::string val = get_agent_mgr()->agent_option(name);
      if (val.empty()) return def;
      try { return std::stoi(val); }
      catch (...) {
         t.trace0("Invalid %s: %s", name, val.c_str());
         return def;
      }
   }

   // -- eAPI queries --

   void run_health_check() {
      if (!vxlan1_oper_up_) return;

      std::set<std::string> current_vteps;
      if (!eapi_get_vtep_list(current_vteps)) return;

      eapi_refresh_mac_vtep_mapping();
      evaluate_all_vtep_health(current_vteps);
   }

   // Returns false on eAPI failure (caller should not modify state).
   bool eapi_get_vtep_list(std::set<std::string> & out) {
      eos::eapi_response_t resp;
      try {
         resp = eapi_mgr_->run_show_cmd("show vxlan vtep");
      } catch (...) {
         t.trace0("eAPI call failed for show vxlan vtep");
         return false;
      }

      if (!resp.success()) {
         t.trace0("show vxlan vtep failed: %s",
                  resp.error_message().c_str());
         return false;
      }

      auto const & responses = resp.responses();
      if (responses.empty()) return true;

      json_error_t jerr;
      json_t * root = json_loads(responses[0].c_str(), 0, &jerr);
      if (!root) {
         t.trace0("JSON parse error for vtep list: %s", jerr.text);
         return false;
      }

      json_t * vteps = json_object_get(root, "vteps");
      if (!vteps) {
         vteps = json_object_get(root, "vtepPeers");
      }

      if (vteps && json_is_array(vteps)) {
         size_t i;
         json_t * val;
         json_array_foreach(vteps, i, val) {
            if (json_is_string(val)) {
               out.insert(json_string_value(val));
            }
         }
      } else if (vteps && json_is_object(vteps)) {
         const char * key;
         json_t * val;
         json_object_foreach(vteps, key, val) {
            out.insert(key);
         }
      } else {
         // Fallback: search nested structures for VTEP IPs
         const char * outer_key;
         json_t * outer_val;
         json_object_foreach(root, outer_key, outer_val) {
            if (json_is_object(outer_val)) {
               const char * inner_key;
               json_t * inner_val;
               json_object_foreach(outer_val, inner_key, inner_val) {
                  if (json_is_array(inner_val)) {
                     size_t i;
                     json_t * elem;
                     json_array_foreach(inner_val, i, elem) {
                        if (json_is_object(elem)) {
                           json_t * ip = json_object_get(elem, "vtepIp");
                           if (!ip) ip = json_object_get(elem, "ip");
                           if (ip && json_is_string(ip)) {
                              out.insert(json_string_value(ip));
                           }
                        } else if (json_is_string(elem)) {
                           out.insert(json_string_value(elem));
                        }
                     }
                  }
               }
            }
         }
      }

      json_decref(root);
      t.trace5("Discovered %zu VTEPs", out.size());
      return true;
   }

   void eapi_refresh_mac_vtep_mapping() {
      eos::eapi_response_t resp;
      try {
         resp = eapi_mgr_->run_show_cmd("show vxlan address-table");
      } catch (...) {
         t.trace0("eAPI call failed for show vxlan address-table");
         return;
      }

      if (!resp.success()) {
         t.trace0("show vxlan address-table failed: %s",
                  resp.error_message().c_str());
         return;
      }

      auto const & responses = resp.responses();
      if (responses.empty()) return;

      json_error_t jerr;
      json_t * root = json_loads(responses[0].c_str(), 0, &jerr);
      if (!root) {
         t.trace0("JSON parse error for address table: %s", jerr.text);
         return;
      }

      std::map<MacLookup, std::string> new_mapping;
      json_t * addresses = nullptr;

      // Try "addresses" key (list or dict with sub-list)
      json_t * addr_node = json_object_get(root, "addresses");
      if (addr_node) {
         if (json_is_array(addr_node)) {
            addresses = addr_node;
         } else if (json_is_object(addr_node)) {
            addresses = json_object_get(addr_node, "addrList");
            if (!addresses) addresses = json_object_get(addr_node, "entries");
         }
      }
      // Try "addrTable" key
      if (!addresses) {
         json_t * tbl = json_object_get(root, "addrTable");
         if (tbl && json_is_object(tbl)) {
            addresses = json_object_get(tbl, "addrList");
            if (!addresses) addresses = json_object_get(tbl, "entries");
         } else if (tbl && json_is_array(tbl)) {
            addresses = tbl;
         }
      }

      if (addresses && json_is_array(addresses)) {
         size_t i;
         json_t * entry;
         json_array_foreach(addresses, i, entry) {
            if (!json_is_object(entry)) continue;

            const char * mac = json_str(entry, "macAddress");
            if (!mac) mac = json_str(entry, "mac");

            const char * vtep = json_str(entry, "vtepAddr");
            if (!vtep) vtep = json_str(entry, "remoteVtep");
            if (!vtep) vtep = json_str(entry, "vtep");

            int vlan = json_int_val(entry, "vlanId");
            if (vlan == 0) vlan = json_int_val(entry, "vlan");

            if (mac && vtep && vlan > 0) {
               new_mapping[MacLookup(vlan, mac)] = vtep;
            }
         }
      }

      mac_to_vtep_ = std::move(new_mapping);
      json_decref(root);
      t.trace5("MAC-VTEP mapping: %zu entries", mac_to_vtep_.size());
   }

   // -- Health evaluation --

   void evaluate_all_vtep_health(std::set<std::string> const & current) {
      double now = monotonic_now();

      // Discover new VTEPs
      for (auto const & ip : current) {
         if (vteps_.find(ip) == vteps_.end()) {
            t.trace0("New VTEP discovered: %s", ip.c_str());
            vteps_[ip] = VtepInfo(ip, now);
         }
      }

      std::vector<std::string> to_remove;

      for (auto & kv : vteps_) {
         auto & vtep = kv.second;
         bool present = current.count(kv.first) > 0;

         // Update MAC count from mapping
         vtep.prev_mac_count = vtep.mac_count;
         vtep.mac_count = 0;
         vtep.mac_addresses.clear();
         for (auto const & m : mac_to_vtep_) {
            if (m.second == kv.first) {
               vtep.mac_count++;
               vtep.mac_addresses.insert(m.first);
            }
         }

         // Update absent counter before evaluation
         if (present) {
            vtep.consecutive_absent = 0;
         } else {
            vtep.consecutive_absent++;
         }

         VtepHealth new_health = evaluate_single_vtep(vtep, present, now);
         if (new_health != vtep.health) {
            std::string reason = health_reason(vtep, present, now);
            transition_vtep(vtep, new_health, reason, now);
         }

         // Garbage collect stale VTEPs
         int gc_limit = config_.absent_cycles_down * 3;
         if (vtep.health == VtepHealth::DOWN
               && vtep.consecutive_absent > gc_limit) {
            t.trace3("Removing stale VTEP: %s", kv.first.c_str());
            delete_vtep_status(kv.first);
            to_remove.push_back(kv.first);
         }
      }

      for (auto const & ip : to_remove) {
         vteps_.erase(ip);
      }
   }

   VtepHealth evaluate_single_vtep(VtepInfo const & vtep,
                                   bool present, double now) {
      if (!vxlan1_oper_up_) return VtepHealth::DOWN;

      if (!present) {
         if (vtep.consecutive_absent >= config_.absent_cycles_down)
            return VtepHealth::DOWN;
         if (vtep.health == VtepHealth::UP
               || vtep.health == VtepHealth::UNKNOWN)
            return VtepHealth::DEGRADED;
         return vtep.health;
      }

      double inactive = now - vtep.last_activity_time;

      if (vtep.mac_count < config_.min_mac_count) {
         if (inactive > config_.down_threshold) return VtepHealth::DOWN;
         if (inactive > config_.degraded_threshold) return VtepHealth::DEGRADED;
         if (vtep.health == VtepHealth::UNKNOWN) return VtepHealth::DEGRADED;
         return vtep.health;
      }

      if (inactive > config_.down_threshold) return VtepHealth::DOWN;
      if (inactive > config_.degraded_threshold) return VtepHealth::DEGRADED;

      if (vtep.prev_mac_count > 0
            && vtep.mac_count < vtep.prev_mac_count / 2
            && vtep.health == VtepHealth::UP) {
         return VtepHealth::DEGRADED;
      }

      return VtepHealth::UP;
   }

   std::string health_reason(VtepInfo const & vtep,
                             bool present, double now) {
      if (!vxlan1_oper_up_) return "Vxlan1 interface down";

      std::ostringstream ss;
      bool need_sep = false;

      auto sep = [&]() {
         if (need_sep) ss << "; ";
         need_sep = true;
      };

      if (!present) {
         sep();
         ss << "absent from VTEP list (" << vtep.consecutive_absent
            << " cycles)";
      }
      if (vtep.mac_count < config_.min_mac_count) {
         sep();
         ss << "mac_count=" << vtep.mac_count
            << " < min=" << config_.min_mac_count;
      }
      double inactive = now - vtep.last_activity_time;
      if (inactive > config_.degraded_threshold) {
         sep();
         char buf[64];
         snprintf(buf, sizeof(buf), "inactive %.0fs", inactive);
         ss << buf;
      }
      if (vtep.prev_mac_count > 0
            && vtep.mac_count < vtep.prev_mac_count / 2) {
         sep();
         ss << "mac_count dropped " << vtep.prev_mac_count
            << "->" << vtep.mac_count;
      }

      std::string result = ss.str();
      return result.empty() ? "healthy" : result;
   }

   // -- State transitions and status --

   void transition_vtep(VtepInfo & vtep, VtepHealth new_health,
                        std::string const & reason, double now) {
      const char * old_str = health_str(vtep.health);
      vtep.health = new_health;
      const char * new_str = health_str(new_health);

      t.trace0("VTEP %s: %s -> %s (%s)", vtep.vtep_ip.c_str(),
               old_str, new_str, reason.c_str());

      std::string prefix = "vtep/" + vtep.vtep_ip;
      get_agent_mgr()->status_set(prefix + "/health", new_str);
      get_agent_mgr()->status_set(prefix + "/mac_count",
                                  std::to_string(vtep.mac_count));
      get_agent_mgr()->status_set(prefix + "/reason", reason);

      char inactive_buf[64];
      snprintf(inactive_buf, sizeof(inactive_buf), "%.1fs ago",
               now - vtep.last_activity_time);
      get_agent_mgr()->status_set(prefix + "/last_activity", inactive_buf);
   }

   void publish_status() {
      get_agent_mgr()->status_set(
         "vxlan1_status", vxlan1_oper_up_ ? "UP" : "DOWN");
      get_agent_mgr()->status_set(
         "vtep_count", std::to_string(vteps_.size()));

      int up = 0, degraded = 0, down = 0;
      for (auto const & kv : vteps_) {
         switch (kv.second.health) {
            case VtepHealth::UP: up++; break;
            case VtepHealth::DEGRADED: degraded++; break;
            case VtepHealth::DOWN: down++; break;
            default: break;
         }
      }

      char summary[128];
      snprintf(summary, sizeof(summary),
               "vteps=%zu up=%d degraded=%d down=%d",
               vteps_.size(), up, degraded, down);
      get_agent_mgr()->status_set("summary", summary);
   }

   void delete_vtep_status(std::string const & vtep_ip) {
      std::string prefix = "vtep/" + vtep_ip;
      get_agent_mgr()->status_del(prefix + "/health");
      get_agent_mgr()->status_del(prefix + "/mac_count");
      get_agent_mgr()->status_del(prefix + "/reason");
      get_agent_mgr()->status_del(prefix + "/last_activity");
   }

   void clear_all_status() {
      for (auto const & kv : vteps_) {
         delete_vtep_status(kv.first);
      }
      get_agent_mgr()->status_del("summary");
      get_agent_mgr()->status_del("vtep_count");
      get_agent_mgr()->status_del("vxlan1_status");
      get_agent_mgr()->status_del("agent_status");
   }

   // -- Helpers --

   static bool is_evpn_remote(eos::mac_entry_type_t t) {
      return t == eos::MAC_ENTRY_EVPN_DYNAMIC_REMOTE
          || t == eos::MAC_ENTRY_EVPN_CONFIGURED_REMOTE
          || t == eos::MAC_ENTRY_PEER_EVPN_REMOTE;
   }

   static double monotonic_now() {
      using namespace std::chrono;
      return duration<double>(steady_clock::now().time_since_epoch()).count();
   }

   static const char * json_str(json_t * obj, const char * key) {
      json_t * val = json_object_get(obj, key);
      if (val && json_is_string(val)) return json_string_value(val);
      return nullptr;
   }

   static int json_int_val(json_t * obj, const char * key) {
      json_t * val = json_object_get(obj, key);
      if (val && json_is_integer(val)) return (int)json_integer_value(val);
      return 0;
   }

   // -- Members --

   eos::intf_mgr * intf_mgr_;
   eos::mac_table_mgr * mac_table_mgr_;
   eos::eapi_mgr * eapi_mgr_;
   eos::tracer t;

   eos::intf_id_t vxlan1_;
   bool vxlan1_oper_up_;

   std::map<std::string, VtepInfo> vteps_;
   std::map<MacLookup, std::string> mac_to_vtep_;
   AgentConfig config_;
};


int main(int argc, char ** argv) {
   eos::sdk sdk(AGENT_NAME);
   VxlanTunnelMonitor agent(sdk);
   sdk.main_loop(argc, argv);
}
