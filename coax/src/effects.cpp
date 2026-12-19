// Resolved checked-tree observations and JSON transport. Effect classification,
// reachability, cycle detection and witness selection belong to effects.coax.
#include "coax.h"
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <spawn.h>
#include <sys/wait.h>
#include <tuple>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>

extern char **environ;

namespace coax {
namespace {
struct ObservedEffectEdge { int64_t from, to; };
struct ObservedEffectSite { int64_t procedure, kind; };
// The expressions seen in one procedure: a flat table that clear() empties
// for what was put in it, since a program has a million expressions and ten
// thousand procedures (a std::set made and freed a node for each, #13142).
struct SeenExprs {
  std::vector<const Expr *> slots;
  std::vector<uint32_t> used;
  static size_t home(const Expr *e,size_t mask) { uint64_t h=(uint64_t)(uintptr_t)e*0x9e3779b97f4a7c15ull;return (size_t)(h>>20)&mask; }
  // True when e was not there.
  bool insert(const Expr *e) {
    if(slots.empty())slots.assign(1024,nullptr);
    if((used.size()+1)*2>slots.size()) {
      std::vector<const Expr *> old;old.swap(slots);slots.assign(old.size()*2,nullptr);used.clear();
      for(const Expr *o:old)if(o)insert(o);
    }
    const size_t mask=slots.size()-1;size_t at=home(e,mask);
    while(slots[at]) {if(slots[at]==e)return false;at=(at+1)&mask;}
    slots[at]=e;used.push_back((uint32_t)at);return true;
  }
  void clear() {for(uint32_t at:used)slots[at]=nullptr;used.clear();}
};
struct EffectFacts {
  const File *file;
  bool language = false;
  std::vector<const ProcDecl *> procedures;
  std::unordered_map<const ProcDecl *,int64_t> ids;
  std::vector<ObservedEffectEdge> edges;
  std::vector<Loc> edge_locations;
  std::vector<ObservedEffectSite> sites;
  std::vector<Loc> site_locations;
  SeenExprs seen;
  std::unordered_set<Type> defaults_seen;
  std::unordered_map<Type,uint8_t> borrowed_memo;
  std::map<const Stmt *,const ProcDecl *> transactions;
  std::vector<std::unique_ptr<ProcDecl>> transaction_procedures;
  std::unordered_set<const ProcDecl *> transaction_roots;
  std::unordered_set<const ProcDecl *> transaction_unsafe_roots;
  bool capture_unsafe = false;
  int64_t current = 0;
  void site(int64_t kind,Loc loc) { sites.push_back({current,kind});site_locations.push_back(loc); }
  static bool borrowed_place(const Expr *e) {
    if(!e)return false;
    if(e->kind==ExprKind::index && e->lhs && e->lhs->type &&
       (e->lhs->type->kind==TypeKind::view || e->lhs->type->kind==TypeKind::string_))return true;
    return (e->kind==ExprKind::field || e->kind==ExprKind::index) && borrowed_place(e->lhs);
  }
  static bool borrowed_type(Type type,std::set<Type> &seen_types) {
    if(!type || !seen_types.insert(type).second)return false;
    if(type->kind==TypeKind::view || type->kind==TypeKind::string_)return true;
    if(type->kind==TypeKind::array)return borrowed_type(type->elem,seen_types);
    if(type->kind==TypeKind::struct_ && type->struct_decl)for(const auto &f:type->struct_decl->fields)if(borrowed_type(f.type,seen_types))return true;
    if(type->kind==TypeKind::result && borrowed_type(type->sum_error,seen_types))return true;
    if((type->kind==TypeKind::result || type->kind==TypeKind::optional) && borrowed_type(type->elem,seen_types))return true;
    if(type->kind==TypeKind::union_ && type->union_decl)for(const auto &v:type->union_decl->variants)if(borrowed_type(v.type,seen_types))return true;
    return false;
  }
  bool borrowed_type_cached(Type type) {
    if(!type)return false;
    auto it=borrowed_memo.find(type);
    if(it!=borrowed_memo.end())return it->second!=0;
    std::set<Type> seen_types;
    const bool r=borrowed_type(type,seen_types);
    borrowed_memo.emplace(type,(uint8_t)(r?1:0));
    return r;
  }
  void defaults(Type type) {
    if(!type || !defaults_seen.insert(type).second)return;
    if(type->kind==TypeKind::array)defaults(type->elem);
    if(type->kind==TypeKind::struct_ && type->struct_decl)
      for(const auto &field:type->struct_decl->fields){expression(field.init);defaults(field.type);}
  }
  void expression(const Expr *e,bool place=false) {
    if(!e)return;
    if(!e->type || e->type->kind==TypeKind::invalid){site(3,e->loc);return;}
    if(e->kind==ExprKind::ct_value)return; // Former compile-time calls are not runtime edges.
    const ProcDecl *cur_p = (current >= 0 && (size_t)current < procedures.size()) ? procedures[(size_t)current] : nullptr;
    const bool elide_trap_effect = cur_p && (cur_p->no_traps || cur_p->total) && file->trap_elide && file->trap_elide->expr_cannot_trap(e);
    if((e->own_effects&2) && !elide_trap_effect)site(4,e->loc);
    if((e->own_effects&4) && !elide_trap_effect)site(10,e->loc); // Conditional overflow; Coax applies arithmetic profile.
    switch(e->kind) {
      case ExprKind::int_lit:case ExprKind::float_lit:case ExprKind::bool_lit:
      case ExprKind::string_lit:case ExprKind::enum_value:return;
      case ExprKind::ident:if(e->constant && e->constant->expr && seen.insert(e->constant->expr))expression(e->constant->expr);return;
      case ExprKind::run:site(3,e->loc);return;
      case ExprKind::call:
        if(e->builtin_print)site(1,e->loc);
        if(e->byte_intrinsic==ByteIntrinsic::secure_zero)site(2,e->loc);
        if(e->byte_intrinsic==ByteIntrinsic::bytes_overlap)site(9,e->loc);
        if(e->byte_intrinsic!=ByteIntrinsic::none && e->byte_intrinsic!=ByteIntrinsic::is_ok && e->byte_intrinsic!=ByteIntrinsic::is_err)site(12,e->loc);
        if(e->intrinsic!=Intrinsic::none)site(7,e->loc);
        if(e->proc){auto it=ids.find(e->proc);edges.push_back({current,it==ids.end()?-1:it->second});edge_locations.push_back(e->loc);}
        else if(!e->builtin_print && e->byte_intrinsic==ByteIntrinsic::none && e->intrinsic==Intrinsic::none)site(3,e->loc);
        for(const Expr *arg:e->args)expression(arg);return;
      case ExprKind::index:
        if(!place && borrowed_place(e))site(5,e->loc);
        expression(e->lhs,place);expression(e->rhs);return;
      case ExprKind::field:expression(e->lhs,place);return;
      case ExprKind::struct_lit:
        defaults(e->type);for(const auto &field:e->fields)expression(field.value);return;
      case ExprKind::array_lit:for(const Expr *arg:e->args)expression(arg);return;
      case ExprKind::cast:case ExprKind::unary:expression(e->lhs);return;
      case ExprKind::binary:
        if(language&&((e->lhs&&e->lhs->type==&T_STRING)||(e->rhs&&e->rhs->type==&T_STRING)))site(5,e->loc);
        expression(e->lhs);expression(e->rhs);return;
      case ExprKind::slice:case ExprKind::ifx:expression(e->lhs);expression(e->rhs);expression(e->third);return;
      case ExprKind::ct_value:return;
      case ExprKind::sum:case ExprKind::some:case ExprKind::try_:
        // v1 has no recoverable-flow/active-variant contract. Preserve all
        // actual child effects and report its unsupported semantics as unknown.
        if(!language)site(3,e->loc);expression(e->lhs);return;
      case ExprKind::null_:if(!language)site(3,e->loc);return;
      case ExprKind::or_else:
        if(!language)site(3,e->loc);expression(e->lhs);expression(e->rhs);return;
      case ExprKind::old_:
        expression(e->lhs);return;
    }
    site(3,e->loc);
  }
  void statement(const Stmt *s) {
    if(!s)return;
    switch(s->kind){case StmtKind::block:case StmtKind::expr:case StmtKind::var:case StmtKind::assign:case StmtKind::ret:case StmtKind::if_:case StmtKind::while_:case StmtKind::for_range:case StmtKind::for_each:case StmtKind::break_:case StmtKind::continue_:case StmtKind::defer:case StmtKind::assert_:case StmtKind::lease_:break;case StmtKind::switch_:if(!language)site(3,s->loc);break;
      case StmtKind::transaction_:
        if(!language)site(3,s->loc);
        else {
          site(5,s->loc); // Capturing undo records reads the mutable input spans.
          site(4,s->loc); // Capture has bounded traversal and allocation checks.
          if(!transactions.count(s)){
          auto p=std::make_unique<ProcDecl>();p->name={"#transaction",12};p->loc=s->loc;p->effect_loc=s->loc;p->effect_present=true;p->body=s->then_;
          const auto *root=p.get();transactions.emplace(s,root);transaction_roots.insert(root);ids.emplace(root,(int64_t)procedures.size());procedures.push_back(root);transaction_procedures.push_back(std::move(p));
          if(capture_unsafe)transaction_unsafe_roots.insert(root);
          }
        }
        break;
      default:site(3,s->loc);break;
    }
    const ProcDecl *cur_p = (current >= 0 && (size_t)current < procedures.size()) ? procedures[(size_t)current] : nullptr;
    const bool cur_nt = cur_p && (cur_p->no_traps || cur_p->total);
    if(s->kind==StmtKind::assert_ && !(cur_nt && file->trap_elide && file->trap_elide->assert_cannot_trap(s)))site(4,s->loc);
    if(s->kind==StmtKind::while_ && s->decreases.count>0 && !(cur_nt && file->trap_elide && file->trap_elide->proved_while_decreases.count(s)))site(4,s->decreases_loc.line?s->decreases_loc:s->loc);
    if(s->kind==StmtKind::for_each && s->expr && s->expr->type && (s->expr->type->kind==TypeKind::view || s->expr->type->kind==TypeKind::string_))site(5,s->loc);
    const bool elide_assign_trap = cur_nt && file->trap_elide && file->trap_elide->assign_cannot_trap(s);
    if((s->own_effects&2) && !elide_assign_trap)site(4,s->loc);
    if((s->own_effects&4) && !elide_assign_trap)site(10,s->loc);
    if(s->kind==StmtKind::var){defaults(s->type);if(s->uninit)site(8,s->loc);}
    if(s->kind==StmtKind::assign && borrowed_place(s->target))site(6,s->loc);
    expression(s->expr);expression(s->expr2);
    for(const Expr *dec:s->decreases)expression(dec);
    expression(s->target,s->kind==StmtKind::assign && s->op==Tok::equal);
    for(const Stmt *child:s->body)statement(child);
    for(const SwitchCase *c:s->cases){expression(c->enum_pattern);statement(c->body);}
    statement(s->then_);statement(s->else_); // Includes defer bodies and every syntactic branch.
  }
  void collect() {
    const size_t est=(size_t)file->procs.count+(size_t)file->checks.count;
    ids.reserve(est*2+16);procedures.reserve(est);
    for(const ProcDecl *p:file->procs){ids.emplace(p,(int64_t)procedures.size());procedures.push_back(p);}
    for(const CheckDecl *c:file->checks)if(c->proc && !ids.count(c->proc)){ids.emplace(c->proc,(int64_t)procedures.size());procedures.push_back(c->proc);}
    const bool has_tx=file->has_transactions;
    for(size_t i=0;i<procedures.size();i++){
      current=(int64_t)i;const auto *p=procedures[i];seen.clear();defaults_seen.clear();
      capture_unsafe=has_tx&&(uninitialized(p->body)||transaction_unsafe_roots.count(p));
      if(language&&has_tx&&transaction_roots.count(p)){site(5,p->loc);site(4,p->loc);}
      if(language&&has_tx&&transaction_unsafe_roots.count(p))site(8,p->loc);
      if(borrowed_type_cached(p->ret))site(11,p->loc);
      if(!p->foreign && p->decreases.count>0){
        for(const Expr *dec:p->decreases)expression(dec);
        if(!(p->no_traps||p->total))site(4,p->decreases_loc.line?p->decreases_loc:p->loc);
      }
      if(p->foreign)site(2,p->loc);else if(!p->body)site(3,p->loc);else statement(p->body);
    }
  }
  static bool uninitialized(const Stmt *s) {
    if(!s)return false;if(s->kind==StmtKind::var&&s->uninit)return true;
    for(const auto *child:s->body)if(uninitialized(child))return true;
    for(const auto *arm:s->cases)if(uninitialized(arm->body))return true;
    return uninitialized(s->then_)||uninitialized(s->else_);
  }
  std::string location(Loc loc) const {
    auto p=source_point(file->src,loc);const auto *u=source_unit_at(file->src,loc);
    return "{\"unit\":"+(u?json_string(u->canonical):std::string("null"))+",\"line\":"+std::to_string(p.loc.line)+",\"column\":"+std::to_string(p.loc.col)+"}";
  }
  static bool overlap(const void *a,size_t an,const void *b,size_t bn) {
    if(!an||!bn)return false;auto x=(uintptr_t)a,y=(uintptr_t)b;return x<=y?y-x<an:x-y<bn;
  }
  bool aliases(const std::vector<int64_t> &p,const std::vector<int64_t> &v,const std::vector<int64_t> &q,const std::vector<int64_t> &d,const std::vector<int64_t> &w)const {
    std::pair<const void *,size_t> spans[]={{p.data(),p.size()*8},{v.data(),v.size()*8},{q.data(),q.size()*8},{d.data(),d.size()*8},{w.data(),w.size()*8},{edges.data(),edges.size()*sizeof(ObservedEffectEdge)},{sites.data(),sites.size()*sizeof(ObservedEffectSite)}};
    for(size_t i=0;i<5;i++)for(size_t j=i+1;j<7;j++)if(overlap(spans[i].first,spans[i].second,spans[j].first,spans[j].second))return true;
    return false;
  }
};
} // namespace

// Native code observes resolved calls and source operations; the Coax policy
// owns capability meanings, required declarations, closure and subset checks.
// Old source is inspected under its original declaration profile by compat;
// every normal build requires explicit boundary and authority contracts.
static bool g_require_effect_declarations = true;
// ---- Realm scripts (coax/script-profile.md) ----
// The compilation is a realm script when its entry unit declares #script. The
// Coax profile (lib/compiler/script-profile.coax) owns every decision; the
// bootstrap compiler has no profile and never sees a script unit.
static uint8_t script_unit_kind(const File *file,Loc loc){const auto *u=source_unit_at(file->src,loc);return u?u->script:0;}
static bool script_compilation(const File *file){return !file->src->units.empty()&&file->src->units[0]->script==1;}
static Loc script_directive(const SourceUnit &u){return {u.first_line+u.script_at.line-1,u.script_at.col,u.begin+u.script_at.offset};}
static bool effect_contracts(const File *file,const EmitOptions &opts) {
  if(file->has_transactions&&opts.quantity_device){error_at(file->src,{1,1,0},"E0971","transaction undo scopes are not qualified for device output");return false;}
  if(!g_require_effect_declarations&&!file->has_transactions){
    bool any_effect=false;
    for(const auto *p:file->procs)if(p->effect_present){any_effect=true;break;}
    if(!any_effect)for(const auto *p:file->generics)if(p->effect_present){any_effect=true;break;}
    if(!any_effect)return true;
  }
  bool valid=true;
  auto declaration=[&](const ProcDecl *p){
    uint32_t allowed=0;
    for(const auto &name:p->effect_names){const auto bits=EC_name({name.name.data,name.name.count});
      if(bits<0){error_at(file->src,name.loc,"E0940","unknown effect capability '"+to_std(name.name)+"'");valid=false;}
      else allowed|=(uint32_t)bits;
    }
    return allowed;
  };
  // A template's declaration is checked even before any concrete call exists.
  for(const auto *p:file->generics){
    declaration(p);
    if(EC_required(g_require_effect_declarations,p->authority,p->export_c||p->bpf_sec.count!=0,p->foreign,false)&&!p->effect_present){
      error_at(file->src,p->loc,"E0942","procedure '"+to_std(p->name)+"' requires #effects in this unit");valid=false;
    }
  }
  EffectFacts f{file,true};f.collect();const size_t n=f.procedures.size();
  std::vector<coax_t_EC_Procedure> procedures(n);
  std::vector<coax_t_EC_Edge> edges;for(const auto &e:f.edges)edges.push_back({e.from,e.to});
  std::vector<coax_t_EC_Site> sites;for(const auto &s:f.sites)sites.push_back({s.procedure,EC_observe(s.kind,opts.wrapping)});
  std::unordered_set<const ProcDecl *> check_procs;
  check_procs.reserve((size_t)file->checks.count*2+8);
  for(const auto *c:file->checks)if(c->proc)check_procs.insert(c->proc);
  const bool script=script_compilation(file);std::vector<uint8_t> script_roots(n,0);
  for(size_t i=0;i<n;i++){
    const auto *p=f.procedures[i];auto &row=procedures[i];row.declared=p->effect_present;row.foreign=p->foreign;
    const bool check=check_procs.count(p)!=0;
    row.required=EC_required(g_require_effect_declarations,p->authority,p->export_c||p->bpf_sec.count!=0,p->foreign,check||to_std(p->name)=="main");
    row.allowed=f.transaction_roots.count(p)?TX_effects():declaration(p);
    if(p->foreign&&p->bpf_helper&&p->effect_present){
      constexpr uint32_t BPF_HELPER_MASK=2u|8u|16u|32u; // foreign | traps | reads | writes
      if((row.allowed&~BPF_HELPER_MASK)==0){
        const uint32_t charged=row.allowed&~2u;
        row.foreign=false;row.declared=true;row.required=false;row.allowed=charged;
        for(size_t k=0;k<f.sites.size();k++)if(f.sites[k].procedure==(int64_t)i&&f.sites[k].kind==2)sites[k].effects=charged;
      }
    }
#ifndef COAX_BOOTSTRAP_IMPORTER
    if(!script||check)continue;
    const uint8_t kind=script_unit_kind(file,p->loc);
    if(kind==2&&p->foreign){
      // An API import: the script that calls it is charged its declared effects, without `foreign`.
      const int64_t charged=SP_import(p->effect_present,row.allowed);
      if(charged<0){error_at(file->src,p->loc,"E0982","script API import '"+to_std(p->name)+"' declares its effects within foreign, reads, writes and traps","write #foreign #effects(foreign, reads); or #effects(foreign, writes);");valid=false;continue;}
      row.foreign=false;row.declared=true;row.required=false;row.allowed=(uint32_t)charged;
      for(size_t k=0;k<f.sites.size();k++)if(f.sites[k].procedure==(int64_t)i&&f.sites[k].kind==2)sites[k].effects=(uint32_t)charged;
    }else if(kind==1&&!f.transaction_roots.count(p)){
      // A script's procedure: bounded whether or not it says so.
      const uint32_t bits=p->effect_present?row.allowed:SP_bound();
      if(!SP_within(bits)){error_at(file->src,p->effect_loc,"E0981","realm script procedure '"+to_std(p->name)+"' may declare only reads, writes and traps","write #effects(reads, writes, traps), or leave the declaration out");valid=false;continue;}
      row.declared=true;row.required=true;row.allowed=bits;script_roots[i]=1;
    }
#endif
  }
  if(!valid)return false;
  // Each root's trace reads the graph and writes its own scratch: the roots
  // are traced on threads (burst, main.cpp), and the few that do not hold are
  // traced again below, in order, for their reports (#13142).
  std::vector<uint8_t> holds(n,0);
  burst(n,16,[&](size_t begin,size_t end,unsigned){
    std::vector<int64_t> parent(n),via(n),queue(n);
    for(size_t root=begin;root<end;root++){
      if(!procedures[root].declared&&!procedures[root].required)continue;
      if(!EC_needs_closure(procedures[root].declared,procedures[root].allowed))continue;
      const auto r=EC_trace({procedures.data(),(int64_t)n},{edges.data(),(int64_t)edges.size()},{sites.data(),(int64_t)sites.size()},(int64_t)root,
        {parent.data(),(int64_t)n},{via.data(),(int64_t)n},{queue.data(),(int64_t)n});
      holds[root]=r.status!=1&&r.status!=2&&r.status!=3;
    }
  });
  std::vector<int64_t> parent(n),via(n),queue(n);
  for(size_t root=0;root<n;root++){
    if(!procedures[root].declared&&!procedures[root].required)continue;
    if(!EC_needs_closure(procedures[root].declared,procedures[root].allowed))continue;
    if(holds[root])continue;
    const auto *p=f.procedures[root];
    auto r=EC_trace({procedures.data(),(int64_t)n},{edges.data(),(int64_t)edges.size()},{sites.data(),(int64_t)sites.size()},(int64_t)root,
      {parent.data(),(int64_t)n},{via.data(),(int64_t)n},{queue.data(),(int64_t)n});
    if(r.status==2){error_at(file->src,p->loc,"E0942","procedure '"+to_std(p->name)+"' requires #effects in this unit");valid=false;continue;}
    if(r.status==1){error_at(file->src,p->loc,"E0943","effect contract graph or scratch was refused");return false;}
    if(r.status!=3)continue;
    std::string missing;const char *names[]={"io","foreign","traps","reads","writes","unsafe","clock","suspends","allocates"};
    for(const char *name:names)if(r.missing&(uint32_t)EC_name({name,(int64_t)strlen(name)})){if(!missing.empty())missing+=", ";missing+=name;}
    std::vector<int64_t> path;for(int64_t at=r.terminal;at>=0;at=parent.at((size_t)at))path.push_back(at);
    std::reverse(path.begin(),path.end());std::string calls;
    for(int64_t at:path){if(!calls.empty())calls+=" -> ";calls+=to_std(f.procedures[(size_t)at]->name);}
    if(script_roots[root])error_at(file->src,p->effect_present?p->effect_loc:p->loc,"E0981","realm script procedure '"+to_std(p->name)+"' may only read, write and trap; it reaches "+missing+"; call path: "+calls,"a realm script computes and calls the script API: no printing, clock, native call or unchecked storage");
    else error_at(file->src,p->effect_loc,"E0941","effect contract of '"+to_std(p->name)+"' excludes "+missing+"; call path: "+calls);
    valid=false;
  }
  return valid;
}

// What a script compilation is, for the manifest and the module face: the
// handlers it exports, its state record and the API imports it can reach.
struct ScriptShape {
  std::string name;
  std::vector<const ProcDecl *> handlers;  // by handler number; null when absent
  Type state = nullptr;                    // the handlers' state record
  std::vector<const ProcDecl *> imports;   // API imports some handler reaches, in declaration order
};
// The structural rules: placement of #foreign and #export_c, handler
// signatures, one fixed-size state record, and no recursion. Effects are
// bounded by effect_contracts.
static bool script_profile(const File *file,ScriptShape *shape=nullptr) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)file;(void)shape;return true;
#else
  const auto &units=file->src->units;if(units.empty())return true;
  bool valid=true;
  for(size_t i=1;i<units.size();i++)if(units[i]->script==1){
    error_at(file->src,script_directive(*units[i]),"E0980","realm script '"+units[i]->script_name+"' is loaded by another unit; a script is the entry file of its own compilation","compile the script by itself; share code through a library unit both load");valid=false;
  }
  if(units[0]->script!=1)return valid;
  const Loc script_loc=script_directive(*units[0]);
  auto is_check=[&](const ProcDecl *p){for(const auto *c:file->checks)if(c->proc==p)return true;return p->check_unit;};
  const int64_t handler_count=SP_handlers();
  std::vector<const ProcDecl *> handlers((size_t)handler_count,nullptr);Type state=nullptr;
  std::string names;for(int64_t h=0;h<handler_count;h++){auto n=SP_handler_name(h);if(h)names+=", ";names.append(n.data,(size_t)n.count);}
  for(const auto *p:file->procs){
    if(is_check(p))continue;
    const uint8_t kind=script_unit_kind(file,p->loc);const std::string name=to_std(p->name);
    const int64_t handler=SP_handler({name.data(),(int64_t)name.size()});
    const uint32_t verdict=SP_proc(kind,p->foreign,p->export_c,handler>=0,name=="main");
    if(verdict==1){error_at(file->src,p->loc,"E0982","#foreign '"+name+"' is outside the script API; a realm script reaches native code only through a #script_api unit","call a procedure of the script API instead");valid=false;continue;}
    if(verdict==2){error_at(file->src,p->loc,"E0984","'"+name+"' is exported, but a realm script exports only its handlers, from its own unit","the handlers are "+names);valid=false;continue;}
    if(verdict==3){error_at(file->src,p->loc,"E0984","a realm script has no main; the engine calls its handlers","the handlers are "+names);valid=false;continue;}
    if(kind!=1||!p->export_c)continue;
    // A handler: (me: u64, mind: [] State, then its own parameters), no result.
    std::string want="(me: u64, mind: [] State";
    int32_t extra=0;for(;extra<2;extra++){const uint32_t k=SP_handler_param(handler,extra);if(!k)break;want+=k==1?", other: u64":k==2?", amount: f32":", timer: s32";}
    want+=")";
    bool shape_ok=p->ret==&T_VOID&&p->params.count==2+extra&&p->params[0].type==&T_U64;
    for(int32_t k=0;shape_ok&&k<extra;k++){const uint32_t want_kind=SP_handler_param(handler,k);Type t=p->params[2+k].type;shape_ok=want_kind==1?t==&T_U64:want_kind==2?t==&T_F32:t==&T_S32;}
    if(!shape_ok){error_at(file->src,p->loc,"E0984","handler '"+name+"' takes "+want+" and returns nothing","write "+name+" :: "+want+" #export_c #effects(reads, writes, traps) { ... }");valid=false;continue;}
    Type view=p->params[1].type;
    const bool fixed=view->kind==TypeKind::view&&view->length==0&&view->elem&&view->elem->kind==TypeKind::struct_&&view->elem->struct_decl&&view->elem->struct_decl->persisted&&script_unit_kind(file,view->elem->struct_decl->loc)==1;
    if(!fixed){error_at(file->src,p->params[1].loc,"E0985","handler '"+name+"' takes its state as a writable view of a #persisted struct the script declares","declare Mind :: struct #persisted { ... } with scalars, enums and fixed arrays, and take mind: [] Mind");valid=false;continue;}
    if(state&&state!=view->elem){error_at(file->src,p->params[1].loc,"E0985","a realm script has one state record; '"+name+"' takes "+std::string(type_name(view->elem))+" where another handler takes "+std::string(type_name(state)),"give every handler the same state type");valid=false;continue;}
    state=view->elem;handlers[(size_t)handler]=p;
  }
  bool any=false;for(const auto *h:handlers)any=any||h;
  if(valid&&!any){error_at(file->src,script_loc,"E0984","realm script '"+units[0]->script_name+"' exports no handler","the handlers are "+names);valid=false;}
  if(!valid)return false;
  // No recursion from any procedure the script declares.
  EffectFacts f{file,true};f.collect();const size_t n=f.procedures.size();
  std::vector<coax_t_SP_Edge> edges;for(const auto &e:f.edges)edges.push_back({e.from,e.to});
  std::vector<uint8_t> seen(n);std::vector<int64_t> stack(n),cursor(n);
  for(size_t root=0;root<n;root++){
    const auto *p=f.procedures[root];if(script_unit_kind(file,p->loc)!=1||is_check(p))continue;
    const int64_t at=SP_cycle((int64_t)n,{edges.data(),(int64_t)edges.size()},(int64_t)root,{seen.data(),(int64_t)n},{stack.data(),(int64_t)n},{cursor.data(),(int64_t)n});
    if(at==-2){error_at(file->src,p->loc,"E0983","the script's call graph was refused");return false;}
    if(at<0)continue;
    error_at(file->src,p->loc,"E0983","realm script procedure '"+to_std(p->name)+"' reaches recursion through '"+to_std(f.procedures[(size_t)at]->name)+"'","a realm script's stack has a known bound: use a loop over a fixed array instead");
    return false;
  }
  if(shape){
    shape->name=units[0]->script_name;shape->handlers=handlers;shape->state=state;
    // The imports some handler reaches: a breadth-first walk of the call edges.
    std::vector<uint8_t> reached(n,0);std::vector<size_t> work;
    for(size_t i=0;i<n;i++)for(const auto *h:handlers)if(h&&f.procedures[i]==h&&!reached[i]){reached[i]=1;work.push_back(i);}
    while(!work.empty()){const size_t at=work.back();work.pop_back();for(const auto &e:f.edges)if((size_t)e.from==at&&!reached[(size_t)e.to]){reached[(size_t)e.to]=1;work.push_back((size_t)e.to);}}
    for(const auto *p:file->procs)if(p->foreign)for(size_t i=0;i<n;i++)if(f.procedures[i]==p&&reached[i])shape->imports.push_back(p);
  }
  return true;
#endif
}

// `coax script FILE`: the manifest (coax.script.v1) of a realm script, or with
// --face the C that gives its module flat exports: rs_abi, rs_state,
// rs_state_size, rs_slots and one rs_<handler> for each handler it declares.
// The state of every thing a script drives is one static array in the module.
static bool script_report(const File *file,bool face,std::string *text) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)file;(void)face;(void)text;
  fprintf(stderr,"coax: realm scripts are unavailable in the bootstrap compiler\n");return false;
#else
  if(!script_compilation(file)){fprintf(stderr,"coax: not a realm script: the entry file declares no #script \"name\";\n");return false;}
  ScriptShape shape;if(!script_profile(file,&shape))return false;
  std::string out;
  if(face){
    const std::string record=c_type(shape.state);
    out="/* Generated by `coax script --face`: the flat exports of realm script '"+shape.name+"'. */\n#include \"script.h\"\n#ifndef RS_SLOTS\n#define RS_SLOTS 64\n#endif\n#define RS_EXPORT(name) __attribute__((export_name(name)))\n";
    out+="static "+record+" rs_minds[RS_SLOTS];\n";
    out+="RS_EXPORT(\"rs_abi\") int32_t rs_abi(void) { return 1; }\n";
    out+="RS_EXPORT(\"rs_state\") int32_t rs_state(void) { return (int32_t)(uintptr_t)rs_minds; }\n";
    out+="RS_EXPORT(\"rs_state_size\") int32_t rs_state_size(void) { return (int32_t)sizeof("+record+"); }\n";
    out+="RS_EXPORT(\"rs_slots\") int32_t rs_slots(void) { return RS_SLOTS; }\n";
    for(size_t h=0;h<shape.handlers.size();h++){
      const auto *p=shape.handlers[h];if(!p)continue;
      const std::string name=to_std(p->name);std::string params,args;
      for(int32_t k=2;k<p->params.count;k++){params+=", "+c_type(p->params[k].type)+" a"+std::to_string(k);args+=", a"+std::to_string(k);}
      out+="RS_EXPORT(\"rs_"+name+"\") void rs_"+name+"(uint64_t me, int32_t slot"+params+") { if ((uint32_t)slot >= RS_SLOTS) __builtin_trap(); "+name+"(me, ("+c_type(p->params[1].type)+"){&rs_minds[slot], 1}"+args+"); }\n";
    }
  }else{
    out="{\"schema\":\"coax.script.v1\",\"name\":"+json_string(shape.name)+",\"handlers\":[";
    bool comma=false;
    for(const auto *p:shape.handlers)if(p){out+=(comma?",":"")+json_string(to_std(p->name));comma=true;}
    out+="],\"state\":{\"type\":"+json_string(type_name(shape.state))+",\"size\":"+std::to_string(shape.state->size)+",\"align\":"+std::to_string(shape.state->align)+",\"fields\":[";
    // The record's own fields, so a code swap keeps each one whose name, type and size are unchanged.
    comma=false;
    for(const auto &field:shape.state->struct_decl->fields){
      out+=(comma?",":"")+std::string("{\"name\":")+json_string(to_std(field.name))+",\"type\":"+json_string(type_name(field.type))+",\"at\":"+std::to_string(field.offset)+",\"size\":"+std::to_string(field.type->size)+"}";comma=true;
    }
    out+="]},\"imports\":[";
    comma=false;
    for(const auto *p:shape.imports){
      out+=(comma?",":"")+std::string("{\"name\":")+json_string(to_std(p->name))+",\"effects\":[";comma=true;
      bool inner=false;for(const auto &e:p->effect_names){const std::string name=to_std(e.name);if(name=="foreign")continue;out+=(inner?",":"")+json_string(name);inner=true;}
      out+="]}";
    }
    out+="]}\n";
  }
  *text=std::move(out);return true;
#endif
}

static bool effects_report(const Source *,const File *file,const EmitOptions &opts,const std::string &selected,std::string *text) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)opts;(void)selected;(void)text;
  fprintf(stderr,"coax: effects inventory is unavailable in the bootstrap compiler\n");return false;
#else
  EffectFacts f{file};f.collect();const size_t n=f.procedures.size();
  std::vector<coax_t_EF_Edge> edges;for(const auto &e:f.edges)edges.push_back({e.from,e.to});
  std::vector<coax_t_EF_Site> sites;for(const auto &s:f.sites)sites.push_back({s.procedure,s.kind});
  std::vector<int64_t> parent(n),via(n),queue(n),degree(n),witness(9);
  std::vector<size_t> roots;
  for(size_t i=0;i<n;i++)if(selected.empty()||to_std(f.procedures[i]->name)==selected)roots.push_back(i);
  if(!selected.empty()&&roots.empty()){fprintf(stderr,"coax: effects procedure '%s' was not found\n",selected.c_str());return false;}
  size_t uninstantiated=0;for(const ProcDecl *t:file->generics){bool used=false;for(const ProcDecl *p:file->procs)used=used||p->origin==t;if(!used)uninstantiated++;}
  const char *names[]={"host_io","foreign_call","unknown_effects","may_trap","borrowed_read","borrowed_write","intrinsic_resources_unqualified","uninitialized_storage","address_observation"};
  std::string out="{\"schema\":\"coax.effects.v1\",\"status\":\"inspected\",\"profile\":{\"arithmetic\":"+json_string(opts.wrapping?"wrapping":"checked")+"},\"scope\":\"conservative checked-AST may-effects, not R11 completion or bounded admission\",\"unknown_policy\":\"foreign resources, intrinsic implementations and borrowed regions remain unqualified; absence of a bit is not an allocation or blocking proof\",\"uninstantiated_templates\":"+std::to_string(uninstantiated)+",\"generic_templates\":"+std::to_string(file->generics.count)+",\"procedure_count\":"+std::to_string(n)+",\"edge_count\":"+std::to_string(f.edges.size())+",\"site_count\":"+std::to_string(f.sites.size());
  out+=",\"sources\":[";bool source_comma=false;for(const auto &u:file->src->units){out+=(source_comma?",":"")+std::string("{\"unit\":")+json_string(u->canonical)+",\"sha256\":"+json_string(unit_text_sha(*u))+"}";source_comma=true;}out+="],\"procedures\":[";
  bool comma=false;
  for(size_t root:roots){
    auto r=EF_trace((int64_t)n,{edges.data(),(int64_t)edges.size()},{sites.data(),(int64_t)sites.size()},(int64_t)root,
      {parent.data(),(int64_t)n},{via.data(),(int64_t)n},{queue.data(),(int64_t)n},{degree.data(),(int64_t)n},{witness.data(),9},opts.wrapping,f.aliases(parent,via,queue,degree,witness));
    if(r.status){fprintf(stderr,"coax: effects inventory refused graph/capacity status %u\n",r.status);return false;}
    const auto *p=f.procedures[root];out+=(comma?",":"")+std::string("{\"id\":")+std::to_string(root)+",\"name\":"+json_string(to_std(p->name))+",\"instance_key\":"+json_string(to_std(p->key))+",\"declaration\":"+f.location(p->loc)+",\"generic_instance\":"+(p->origin?"true":"false")+",\"effects_mask\":"+std::to_string(r.effects)+",\"reachable_procedures\":"+std::to_string(r.reached)+",\"reachable_recursion\":"+(r.recursive?"true":"false")+",\"acyclic_removed\":"+std::to_string(r.acyclic_removed)+",\"effects\":[";comma=true;
    bool bit_comma=false;
    for(int bit=0;bit<9;bit++)if(r.effects&EF_bit(bit)){
      size_t at=(size_t)witness[(size_t)bit];const auto &site=f.sites.at(at);std::vector<int64_t> path;
      for(int64_t node=site.procedure;node!=-1;node=parent.at((size_t)node))path.push_back(node);
      std::reverse(path.begin(),path.end());out+=(bit_comma?",":"")+std::string("{\"kind\":")+json_string(names[bit])+",\"site_kind\":"+std::to_string(site.kind)+",\"site\":"+f.location(f.site_locations[at])+",\"path\":[";bit_comma=true;
      bool path_comma=false;for(int64_t node:path){const auto *callee=f.procedures[(size_t)node];out+=(path_comma?",":"")+std::string("{\"procedure\":")+std::to_string(node)+",\"name\":"+json_string(to_std(callee->name))+",\"instance_key\":"+json_string(to_std(callee->key))+",\"declaration\":"+f.location(callee->loc);if(via[(size_t)node]>=0)out+=",\"call\":"+f.location(f.edge_locations[(size_t)via[(size_t)node]]);out+="}";path_comma=true;}out+="]}";
    }
    out+="]}";
  }
  out+="]}\n";*text=std::move(out);return true;
#endif
}

static bool trust_report(const Source *,const File *file,const EmitOptions &opts,const std::string &selected,const std::string &compiler_sha,std::string *text) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)file;(void)opts;(void)selected;(void)compiler_sha;(void)text;
  fprintf(stderr,"coax: trust manifest is unavailable in the bootstrap compiler\n");return false;
#else
  EffectFacts f{file};f.collect();const size_t n=f.procedures.size();
  std::vector<coax_t_EF_Edge> edges;edges.reserve(f.edges.size());
  for(const auto &e:f.edges)edges.push_back({e.from,e.to});
  std::vector<coax_t_EF_Site> sites;sites.reserve(f.sites.size());
  for(const auto &s:f.sites)sites.push_back({s.procedure,s.kind});
  std::unordered_set<const ProcDecl *> check_procs;
  check_procs.reserve((size_t)file->checks.count*2+8);
  for(const auto *c:file->checks)if(c->proc)check_procs.insert(c->proc);

  auto proc_unit=[&](const ProcDecl *p)->std::string{
    const auto *u=source_unit_at(file->src,p->loc);return u?u->canonical:std::string();
  };
  auto proc_less=[&](size_t a,size_t b){
    const auto *pa=f.procedures[a],*pb=f.procedures[b];
    const std::string na=to_std(pa->name),nb=to_std(pb->name);
    if(na!=nb)return na<nb;
    const std::string ka=to_std(pa->key),kb=to_std(pb->key);
    if(ka!=kb)return ka<kb;
    const std::string ua=proc_unit(pa),ub=proc_unit(pb);
    if(ua!=ub)return ua<ub;
    const auto la=source_point(file->src,pa->loc).loc,lb=source_point(file->src,pb->loc).loc;
    if(la.line!=lb.line)return la.line<lb.line;
    if(la.col!=lb.col)return la.col<lb.col;
    return a<b;
  };
  auto is_product_proc=[&](const ProcDecl *p){
    return !p->foreign&&!p->check_unit&&!check_procs.count(p)&&!f.transaction_roots.count(p);
  };

  std::vector<size_t> roots;
  if(!selected.empty()){
    for(size_t i=0;i<n;i++)if(to_std(f.procedures[i]->name)==selected)roots.push_back(i);
    if(roots.empty()){fprintf(stderr,"coax: trust procedure '%s' was not found\n",selected.c_str());return false;}
  }else{
    for(size_t i=0;i<n;i++){
      const auto *p=f.procedures[i];if(!is_product_proc(p))continue;
      if((!opts.library&&str_eq(p->name,"main"))||(p->root_source&&(p->export_c||p->bpf_sec.count!=0)))roots.push_back(i);
    }
    if(roots.empty())for(size_t i=0;i<n;i++)if(is_product_proc(f.procedures[i])&&f.procedures[i]->root_source)roots.push_back(i);
    if(roots.empty())for(size_t i=0;i<n;i++){const auto *p=f.procedures[i];if(is_product_proc(p)&&(p->export_c||p->bpf_sec.count!=0))roots.push_back(i);}
    if(roots.empty())for(size_t i=0;i<n;i++)if(is_product_proc(f.procedures[i]))roots.push_back(i);
  }
  std::sort(roots.begin(),roots.end(),proc_less);

  std::vector<int64_t> parent(n),via(n),queue(n),degree(n),witness(9);
  std::vector<uint8_t> reached(n,0);
  struct RootSummary { size_t index; int64_t reached; bool recursive; };
  std::vector<RootSummary> root_rows;root_rows.reserve(roots.size());
  std::map<size_t,std::vector<std::string>> foreign_witness;

  for(size_t root:roots){
    auto r=EF_trace((int64_t)n,{edges.data(),(int64_t)edges.size()},{sites.data(),(int64_t)sites.size()},(int64_t)root,
      {parent.data(),(int64_t)n},{via.data(),(int64_t)n},{queue.data(),(int64_t)n},{degree.data(),(int64_t)n},{witness.data(),9},opts.wrapping,f.aliases(parent,via,queue,degree,witness));
    if(r.status){fprintf(stderr,"coax: trust manifest refused graph/capacity status %u\n",r.status);return false;}
    root_rows.push_back({root,r.reached,r.recursive});
    for(size_t node=0;node<n;node++){
      if(parent[node]==-2)continue;
      reached[node]=1;
      if(!f.procedures[node]->foreign)continue;
      std::vector<int64_t> chain;
      for(int64_t at=(int64_t)node;at!=-1;at=parent.at((size_t)at))chain.push_back(at);
      std::reverse(chain.begin(),chain.end());
      std::vector<std::string> names;names.reserve(chain.size());
      for(int64_t at:chain)names.push_back(to_std(f.procedures[(size_t)at]->name));
      auto it=foreign_witness.find(node);
      if(it==foreign_witness.end()||std::make_pair(names.size(),names)<std::make_pair(it->second.size(),it->second))
        foreign_witness[node]=std::move(names);
    }
  }

  auto declared_effects_json=[](const ProcDecl *p){
    std::vector<std::string> names;
    for(const auto &e:p->effect_names)names.push_back(to_std(e.name));
    std::sort(names.begin(),names.end());
    names.erase(std::unique(names.begin(),names.end()),names.end());
    std::string out="[";
    for(size_t i=0;i<names.size();i++)out+=(i?",":"")+json_string(names[i]);
    return out+"]";
  };
  auto signature_text=[](const ProcDecl *p){
    std::string sig="(";
    for(int32_t k=0;k<p->params.count;k++){
      if(k)sig+=", ";
      sig+=to_std(p->params[k].name)+": "+type_name(p->params[k].type);
    }
    sig+=")";
    if(p->ret&&p->ret!=&T_VOID)sig+=std::string(" -> ")+type_name(p->ret);
    return sig;
  };

  std::vector<const SourceUnit *> sorted_units;sorted_units.reserve(file->src->units.size());
  for(const auto &u:file->src->units)sorted_units.push_back(u.get());
  std::sort(sorted_units.begin(),sorted_units.end(),[](const SourceUnit *a,const SourceUnit *b){return a->canonical<b->canonical;});

  std::vector<size_t> foreign_nodes;foreign_nodes.reserve(foreign_witness.size());
  for(const auto &[node,_]:foreign_witness)foreign_nodes.push_back(node);
  std::sort(foreign_nodes.begin(),foreign_nodes.end(),proc_less);

  struct WrappingUnit { std::set<std::string> procs; size_t overflow_sites = 0; };
  std::map<std::string,WrappingUnit> wrapping_by_unit;
  if(opts.wrapping){
    for(size_t i=0;i<n;i++){
      if(!reached[i]||f.procedures[i]->foreign)continue;
      const auto *u=source_unit_at(file->src,f.procedures[i]->loc);
      if(u)wrapping_by_unit[u->canonical].procs.insert(to_std(f.procedures[i]->name));
    }
    for(const auto &s:f.sites){
      if(s.kind!=10||s.procedure<0||(size_t)s.procedure>=n||!reached[(size_t)s.procedure])continue;
      const auto *u=source_unit_at(file->src,f.procedures[(size_t)s.procedure]->loc);
      if(u)wrapping_by_unit[u->canonical].overflow_sites++;
    }
  }

  struct EquivalentMutant { std::string unit; int32_t line=0; std::string procedure,reason; bool has_reason=false; };
  std::vector<EquivalentMutant> eq_mutants;
  std::set<std::tuple<std::string,int32_t,int32_t>> scanned_spans;
  for(size_t i=0;i<n;i++){
    if(!reached[i])continue;
    const auto *p=f.procedures[i];
    if(!p->authority||p->foreign||p->check_unit||check_procs.count(p)||f.transaction_roots.count(p))continue;
    bool generated=false;
    for(const GeneratedRegion &region:file->src->generated)if(p->loc.offset>=region.start&&p->loc.offset<region.end){generated=true;break;}
    if(generated)continue;
    const SourceUnit *u=source_unit_at(file->src,p->loc);
    if(!u||p->end<=p->loc.offset||p->loc.offset<u->begin||p->end>u->end||(size_t)(p->end-u->begin)>u->text.size())continue;
    const int32_t start=p->loc.offset-u->begin;
    int32_t stop=p->end-u->begin;
    size_t tail=(size_t)stop;
    while(tail<u->text.size()&&(u->text[tail]==' '||u->text[tail]=='\t'))tail++;
    if(tail+1<u->text.size()&&u->text[tail]=='/'&&u->text[tail+1]=='/'){
      while(tail<u->text.size()&&u->text[tail]!='\n')tail++;
      stop=(int32_t)tail;
    }
    if(!scanned_spans.emplace(u->canonical,start,stop).second)continue;
    const std::string proc_name=to_std(p->origin?p->origin->name:p->name);
    int32_t line=1;
    for(int32_t k=0;k<start;k++)if(u->text[(size_t)k]=='\n')line++;
    const std::string &t=u->text;
    size_t at=(size_t)start,end=(size_t)stop;
    int block=0;
    while(at<end){
      if(t[at]=='\n'){line++;at++;continue;}
      if(block){
        if(at+1<end&&t[at]=='/'&&t[at+1]=='*'){block++;at+=2;}
        else if(at+1<end&&t[at]=='*'&&t[at+1]=='/'){block--;at+=2;}
        else at++;
        continue;
      }
      if(t[at]=='"'||t[at]=='\''){
        const char quote=t[at++];
        while(at<end){
          if(t[at]=='\n'){line++;at++;break;}
          if(t[at]=='\\'){at++;if(at<end){if(t[at]=='\n')line++;at++;}}
          else if(t[at++]==quote)break;
        }
        continue;
      }
      if(at+1<end&&t[at]=='/'&&t[at+1]=='*'){block++;at+=2;continue;}
      if(at+1<end&&t[at]=='/'&&t[at+1]=='/'){
        size_t line_end=at;
        while(line_end<t.size()&&t[line_end]!='\n')line_end++;
        static constexpr const char MARKER[]="// mutant: equivalent";
        constexpr size_t MARKER_LEN=sizeof(MARKER)-1;
        if(line_end-at>=MARKER_LEN&&t.compare(at,MARKER_LEN,MARKER)==0){
          const size_t after=at+MARKER_LEN;
          if(after==line_end||t[after]==' '||t[after]=='\t'||t[after]=='\r'||t[after]==':'){
            size_t r0=after;
            if(r0<line_end&&t[r0]==':')r0++;
            while(r0<line_end&&(t[r0]==' '||t[r0]=='\t'||t[r0]=='\r'))r0++;
            size_t r1=line_end;
            while(r1>r0&&(t[r1-1]==' '||t[r1-1]=='\t'||t[r1-1]=='\r'))r1--;
            std::string reason=t.substr(r0,r1-r0);
            bool has_alnum=false;
            for(unsigned char ch:reason)if(std::isalnum(ch)){has_alnum=true;break;}
            eq_mutants.push_back({u->canonical,line,proc_name,std::move(reason),has_alnum});
          }
        }
        at=line_end<end?line_end:end;
        continue;
      }
      at++;
    }
  }
  std::sort(eq_mutants.begin(),eq_mutants.end(),[](const EquivalentMutant &a,const EquivalentMutant &b){
    if(a.unit!=b.unit)return a.unit<b.unit;
    if(a.line!=b.line)return a.line<b.line;
    if(a.procedure!=b.procedure)return a.procedure<b.procedure;
    return a.reason<b.reason;
  });

  size_t reachable_count=0,authority_count=0;
  for(size_t i=0;i<n;i++){
    if(!reached[i])continue;
    reachable_count++;
    if(f.procedures[i]->authority&&!f.procedures[i]->foreign)authority_count++;
  }

  std::string out="{\"schema\":\"coax.trust.v1\",\"compiler\":{\"version\":"+json_string(COAX_RELEASE_VERSION)+",\"sha256\":"+(compiler_sha.empty()?std::string("null"):json_string(compiler_sha))+"},\"profile\":{\"arithmetic\":"+json_string(opts.wrapping?"wrapping":"checked")+"},\"roots\":[";
  bool comma=false;
  for(const auto &row:root_rows){
    const auto *p=f.procedures[row.index];
    out+=(comma?",":"")+std::string("{\"name\":")+json_string(to_std(p->name))+",\"instance_key\":"+json_string(to_std(p->key))+",\"declaration\":"+f.location(p->loc)+",\"generic_instance\":"+(p->origin?"true":"false")+",\"export_c\":"+(p->export_c?"true":"false")+",\"authority\":"+(p->authority?"true":"false")+",\"effects\":"+declared_effects_json(p)+",\"reachable_procedures\":"+std::to_string(row.reached)+",\"reachable_recursion\":"+(row.recursive?"true":"false")+"}";
    comma=true;
  }
  out+="],\"sources\":[";
  comma=false;
  for(const auto *u:sorted_units){
    out+=(comma?",":"")+std::string("{\"path\":")+json_string(u->canonical)+",\"sha256\":"+json_string(unit_text_sha(*u))+",\"authority\":"+(u->authority?"true":"false")+",\"module\":"+(u->module.empty()?std::string("null"):json_string(u->module))+",\"arithmetic\":"+json_string(opts.wrapping?"wrapping":"checked")+"}";
    comma=true;
  }
  out+="],\"foreign_assumptions\":[";
  comma=false;
  for(size_t node:foreign_nodes){
    const auto *p=f.procedures[node];
    const auto &wpath=foreign_witness.at(node);
    out+=(comma?",":"")+std::string("{\"name\":")+json_string(to_std(p->name))+",\"declaration\":"+f.location(p->loc)+",\"signature\":"+json_string(signature_text(p))+",\"effects\":"+declared_effects_json(p)+",\"stack_bound_bytes\":"+(p->has_stack_bound?std::to_string(p->stack_bound):std::string("null"))+",\"witness_path\":[";
    for(size_t k=0;k<wpath.size();k++)out+=(k?",":"")+json_string(wpath[k]);
    out+="]}";
    comma=true;
  }
  out+="],\"unsafe_blocks\":[],\"arithmetic_exemptions\":[";
  comma=false;
  for(const auto &[unit,info]:wrapping_by_unit){
    out+=(comma?",":"")+std::string("{\"unit\":")+json_string(unit)+",\"arithmetic\":\"wrapping\",\"procedures\":[";
    bool pcomma=false;
    for(const auto &pname:info.procs){out+=(pcomma?",":"")+json_string(pname);pcomma=true;}
    out+="],\"overflow_sites\":"+std::to_string(info.overflow_sites)+"}";
    comma=true;
  }
  out+="],\"equivalent_mutants\":[";
  comma=false;
  for(const auto &m:eq_mutants){
    out+=(comma?",":"")+std::string("{\"unit\":")+json_string(m.unit)+",\"line\":"+std::to_string(m.line)+",\"procedure\":"+json_string(m.procedure)+",\"reason\":"+json_string(m.reason)+",\"has_reason\":"+(m.has_reason?"true":"false")+"}";
    comma=true;
  }
  out+="],\"summary\":{\"root_count\":"+std::to_string(root_rows.size())+",\"reachable_procedures\":"+std::to_string(reachable_count)+",\"authority_procedures\":"+std::to_string(authority_count)+",\"foreign_count\":"+std::to_string(foreign_nodes.size())+",\"unsafe_count\":0,\"wrapping_units\":"+std::to_string(wrapping_by_unit.size())+",\"equivalent_mutant_count\":"+std::to_string(eq_mutants.size())+"}}\n";
  *text=std::move(out);return true;
#endif
}

bool stack_admit(const File *file, const EmitOptions &opts) {
  if (!opts.quantity_device) return true;
  bool ok = true;
  for (const ProcDecl *p : file->generics) {
    if (p->has_stack_bound) {
      error_at(file->src, p->stack_bound_loc, "E0949",
               "#stack_bound is only supported on host C11 targets, not device shaders or GPU kernels",
               "remove #stack_bound on device procedures or verify stack bounds on host C11 builds");
      ok = false;
    }
  }
  for (const ProcDecl *p : file->procs) {
    if (p->origin) continue;
    if (p->has_stack_bound) {
      error_at(file->src, p->stack_bound_loc, "E0949",
               "#stack_bound is only supported on host C11 targets, not device shaders or GPU kernels",
               "remove #stack_bound on device procedures or verify stack bounds on host C11 builds");
      ok = false;
    }
  }
  return ok;
}

namespace {
struct SuSymbolRecord {
  bool present = false;
  int64_t main_bytes = 0;
  int64_t clone_bytes = 0;
  int64_t part_bytes = 0;
  bool is_dynamic = false;
  std::string qualifier;
  int64_t bytes() const { return std::max(main_bytes, clone_bytes) + part_bytes; }
};

int run_captured_process(const std::vector<std::string> &args, std::string *out_str, std::string *err_str) {
  if (out_str) out_str->clear();
  if (err_str) err_str->clear();
  int out_pipe[2] = {-1, -1};
  int err_pipe[2] = {-1, -1};
  if (pipe(out_pipe) != 0) return -1;
  if (pipe(err_pipe) != 0) { close(out_pipe[0]); close(out_pipe[1]); return -1; }
  fcntl(out_pipe[0], F_SETFD, FD_CLOEXEC);
  fcntl(out_pipe[1], F_SETFD, FD_CLOEXEC);
  fcntl(err_pipe[0], F_SETFD, FD_CLOEXEC);
  fcntl(err_pipe[1], F_SETFD, FD_CLOEXEC);

  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDOUT_FILENO);
  posix_spawn_file_actions_adddup2(&actions, err_pipe[1], STDERR_FILENO);
  posix_spawn_file_actions_addclose(&actions, out_pipe[0]);
  posix_spawn_file_actions_addclose(&actions, out_pipe[1]);
  posix_spawn_file_actions_addclose(&actions, err_pipe[0]);
  posix_spawn_file_actions_addclose(&actions, err_pipe[1]);

  std::vector<char *> argv;
  argv.reserve(args.size() + 1);
  for (const std::string &a : args) argv.push_back(const_cast<char *>(a.c_str()));
  argv.push_back(nullptr);

  pid_t pid = -1;
  const int sp_err = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), environ);
  posix_spawn_file_actions_destroy(&actions);
  close(out_pipe[1]);
  close(err_pipe[1]);
  if (sp_err != 0) {
    close(out_pipe[0]);
    close(err_pipe[0]);
    return 127;
  }

  auto drain_fd = [](int fd, std::string *dst) {
    char buf[4096];
    for (;;) {
      ssize_t n = read(fd, buf, sizeof buf);
      if (n < 0) { if (errno == EINTR) continue; break; }
      if (n == 0) break;
      if (dst) dst->append(buf, (size_t)n);
    }
    close(fd);
  };
  // Drain both pipes; stderr/stdout from cc -version/-dumpmachine/-c are small,
  // but read stderr on a helper thread if both are requested to avoid pipe deadlock.
  if (out_str && err_str) {
    std::thread err_reader([&] { drain_fd(err_pipe[0], err_str); });
    drain_fd(out_pipe[0], out_str);
    err_reader.join();
  } else {
    drain_fd(out_pipe[0], out_str);
    drain_fd(err_pipe[0], err_str);
  }

  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) return 1;
  }
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
  return 1;
}

struct CcStackMeta {
  std::string command;
  std::string version;
  std::string target;
};

bool query_cc_stack_meta(CcStackMeta *meta) {
  const char *cc_env = getenv("COAX_CC");
  const std::string cc = (cc_env && *cc_env) ? std::string(cc_env) : std::string("cc");
  const char *path_env = getenv("PATH");
  const std::string cache_key = cc + "\n" + (path_env ? std::string(path_env) : std::string());

  static std::mutex mu;
  static std::string cached_key;
  static CcStackMeta cached_meta;
  {
    std::lock_guard<std::mutex> lock(mu);
    if (!cached_key.empty() && cached_key == cache_key) {
      *meta = cached_meta;
      return true;
    }
  }

  std::string ver_out, ver_err, tgt_out, tgt_err;
  if (run_captured_process({cc, "--version"}, &ver_out, &ver_err) != 0 && ver_out.empty() && ver_err.empty()) {
    fprintf(stderr, "coax: cannot query C compiler '%s --version'\n", cc.c_str());
    return false;
  }
  const std::string &ver_src = !ver_out.empty() ? ver_out : ver_err;
  std::string first_line;
  for (char c : ver_src) {
    if (c == '\n' || c == '\r') {
      if (!first_line.empty()) break;
      continue;
    }
    first_line.push_back(c);
  }
  while (!first_line.empty() && (first_line.back() == ' ' || first_line.back() == '\t')) first_line.pop_back();

  if (run_captured_process({cc, "-dumpmachine"}, &tgt_out, &tgt_err) != 0 && tgt_out.empty()) {
    fprintf(stderr, "coax: cannot query C compiler target triple via '%s -dumpmachine'\n", cc.c_str());
    return false;
  }
  std::string triple;
  for (char c : tgt_out) {
    if (c == '\n' || c == '\r') {
      if (!triple.empty()) break;
      continue;
    }
    triple.push_back(c);
  }
  while (!triple.empty() && (triple.back() == ' ' || triple.back() == '\t')) triple.pop_back();

  meta->command = cc;
  meta->version = first_line;
  meta->target = triple;
  {
    std::lock_guard<std::mutex> lock(mu);
    cached_key = cache_key;
    cached_meta = *meta;
  }
  return true;
}

bool parse_su_text(const std::string &text, std::unordered_map<std::string, SuSymbolRecord> *out, std::string *err) {
  size_t pos = 0;
  const size_t n = text.size();
  while (pos < n) {
    size_t nl = text.find('\n', pos);
    if (nl == std::string::npos) nl = n;
    std::string_view line(text.data() + pos, nl - pos);
    pos = nl + 1;
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.remove_suffix(1);
    if (line.empty()) continue;

    const size_t t1 = line.find('\t');
    const size_t t2 = t1 == std::string_view::npos ? std::string_view::npos : line.find('\t', t1 + 1);
    if (t1 == std::string_view::npos || t2 == std::string_view::npos) {
      if (err) *err = "malformed -fstack-usage record: '" + std::string(line) + "'";
      return false;
    }
    const std::string_view f0 = line.substr(0, t1);
    const std::string_view f1 = line.substr(t1 + 1, t2 - (t1 + 1));
    std::string_view f2 = line.substr(t2 + 1);
    const size_t t3 = f2.find('\t');
    if (t3 != std::string_view::npos) f2 = f2.substr(0, t3);

    const size_t last_colon = f0.rfind(':');
    const std::string_view raw_sym = last_colon == std::string_view::npos ? f0 : f0.substr(last_colon + 1);
    if (raw_sym.empty() || f1.empty() || f2.empty()) {
      if (err) *err = "empty field in -fstack-usage record: '" + std::string(line) + "'";
      return false;
    }
    int64_t bytes = 0;
    for (char ch : f1) {
      if (ch < '0' || ch > '9') {
        if (err) *err = "non-integer frame size in -fstack-usage record: '" + std::string(line) + "'";
        return false;
      }
      const int64_t d = ch - '0';
      if (bytes > (INT64_MAX - d) / 10) {
        if (err) *err = "frame size overflow in -fstack-usage record: '" + std::string(line) + "'";
        return false;
      }
      bytes = bytes * 10 + d;
    }

    const size_t dot = raw_sym.find('.');
    const std::string base_sym(dot == std::string_view::npos ? raw_sym : raw_sym.substr(0, dot));
    const std::string_view suffix = dot == std::string_view::npos ? std::string_view() : raw_sym.substr(dot);
    auto &rec = (*out)[base_sym];
    rec.present = true;
    if (dot == std::string_view::npos) {
      rec.main_bytes = std::max(rec.main_bytes, bytes);
    } else if (suffix.find(".part.") != std::string_view::npos || suffix.find(".cold") != std::string_view::npos) {
      rec.part_bytes = std::max(rec.part_bytes, bytes);
    } else {
      rec.clone_bytes = std::max(rec.clone_bytes, bytes);
    }
    if (f2 != "static") {
      rec.is_dynamic = true;
      if (rec.qualifier.empty()) rec.qualifier = std::string(f2);
    } else if (rec.qualifier.empty()) {
      rec.qualifier = "static";
    }
  }
  return true;
}

bool compile_and_extract_su(const std::string &cc, const EmitOptions &c_opts, const std::string &c_source,
                            std::unordered_map<std::string, SuSymbolRecord> *su_out) {
  const char *tmp = getenv("TMPDIR");
  std::string dir = std::string(tmp && *tmp ? tmp : "/tmp");
  if (dir.back() != '/') dir += '/';
  dir += "coax-stack-XXXXXX";
  if (!mkdtemp(&dir[0])) {
    fprintf(stderr, "coax: cannot create temporary directory for -fstack-usage\n");
    return false;
  }
  struct DirCleanup {
    std::string path;
    ~DirCleanup() {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
    }
  } cleanup{dir};

  const std::string c_path = dir + "/unit.c";
  const std::string o_path = dir + "/unit.o";
  const std::string su_path = dir + "/unit.su";
  {
    std::ofstream cf(c_path, std::ios::binary);
    cf.write(c_source.data(), (std::streamsize)c_source.size());
    if (!cf.good()) {
      fprintf(stderr, "coax: cannot write temporary C source for -fstack-usage\n");
      return false;
    }
  }

  std::vector<std::string> args = {
      cc, "-std=c11", "-w", "-O" + std::to_string(c_opts.optimization),
      "-ffp-contract=off", "-fno-builtin-sin", "-fno-builtin-cos",
      "-fstack-usage", "-c", "-o", o_path, c_path
  };
  std::string cc_out, cc_err;
  const int rc = run_captured_process(args, &cc_out, &cc_err);
  if (rc != 0) {
    fprintf(stderr, "coax: C compiler '%s' failed under -fstack-usage (exit %d)%s%s\n",
            cc.c_str(), rc, cc_err.empty() ? "" : ": ", cc_err.c_str());
    return false;
  }

  std::string found_su = su_path;
  std::error_code ec;
  if (!std::filesystem::is_regular_file(found_su, ec)) {
    found_su.clear();
    for (const auto &entry : std::filesystem::directory_iterator(dir, ec)) {
      if (entry.is_regular_file(ec) && entry.path().extension() == ".su") {
        found_su = entry.path().string();
        break;
      }
    }
  }
  if (found_su.empty()) {
    fprintf(stderr, "coax: C compiler '%s' produced no .su output under -fstack-usage\n", cc.c_str());
    return false;
  }
  std::ifstream sf(found_su, std::ios::binary);
  if (!sf.good()) {
    fprintf(stderr, "coax: cannot read '%s'\n", found_su.c_str());
    return false;
  }
  std::string su_text((std::istreambuf_iterator<char>(sf)), std::istreambuf_iterator<char>());
  std::string parse_err;
  if (!parse_su_text(su_text, su_out, &parse_err)) {
    fprintf(stderr, "coax: %s\n", parse_err.c_str());
    return false;
  }
  return true;
}

struct StackWitnessStep {
  std::string proc;
  std::string c_symbol;
  std::string kind; // "coax" | "foreign"
  std::string file;
  int32_t line = 0;
  int64_t self_bytes = 0;
  int64_t cumulative_bytes = 0;
};

struct StackRootResult {
  const ProcDecl *proc = nullptr;
  std::string proc_name;
  std::string instance_key;
  std::string c_symbol;
  std::string file;
  int32_t line = 0;
  bool has_declared_bound = false;
  int64_t declared_bound = 0;
  std::string status; // "bounded" | "recursive" | "dynamic_frame" | "foreign_unbounded"
  int64_t self_bytes = 0;
  bool has_max_total = false;
  int64_t max_total_bytes = 0;
  bool has_within_bound = false;
  bool within_bound = false;
  std::string unbounded_reason;
  std::vector<StackWitnessStep> witness_chain;
  std::string unbounded_foreign_name;
  std::string dynamic_target_name;
};

struct StackAnalysisOutput {
  CcStackMeta cc_meta;
  std::string profile_name; // "debug" | "release"
  std::string opt_flag;     // "-O0" | "-O2" ...
  std::vector<StackRootResult> roots;
  bool bounds_ok = true;
};

bool analyze_stack_graph(const File *file, const EmitOptions &in_opts, bool match_build_defaults,
                         const std::string &selected_proc, bool enforce_declared_bounds,
                         StackAnalysisOutput *out) {
  EffectFacts f{file};
  f.collect();
  const size_t n_ef = f.procedures.size();

  std::unordered_set<const ProcDecl *> check_procs;
  check_procs.reserve((size_t)file->checks.count * 2 + 8);
  for (const auto *c : file->checks) if (c->proc) check_procs.insert(c->proc);

  auto proc_unit = [&](const ProcDecl *p) -> std::string {
    const auto *u = source_unit_at(file->src, p->loc);
    return u ? u->canonical : file->src->path;
  };

  bool has_main = false;
  for (const ProcDecl *p : file->procs) {
    if (!p->foreign && !p->check_unit && !check_procs.count(p) && str_eq(p->name, "main")) {
      has_main = true;
      break;
    }
  }

  EmitOptions c_opts = in_opts;
  c_opts.library = in_opts.library || !has_main;
  if (match_build_defaults && c_opts.development && c_opts.optimization == 0 && !c_opts.bpf) {
    c_opts.debug_info = true;
  }

  // Collect candidate concrete procedures (excluding check procs and synthetic #transaction pseudoprocs).
  std::vector<const ProcDecl *> all_procs;
  std::unordered_map<const ProcDecl *, size_t> proc_to_idx;
  for (size_t i = 0; i < n_ef; i++) {
    const ProcDecl *p = f.procedures[i];
    if (p->check_unit || check_procs.count(p) || f.transaction_roots.count(p)) continue;
    if (proc_to_idx.emplace(p, all_procs.size()).second) all_procs.push_back(p);
  }

  auto proc_idx_less = [&](size_t a, size_t b) {
    const ProcDecl *pa = all_procs[a], *pb = all_procs[b];
    const std::string na = to_std(pa->name), nb = to_std(pb->name);
    if (na != nb) return na < nb;
    const std::string ka = to_std(pa->key), kb = to_std(pb->key);
    if (ka != kb) return ka < kb;
    const std::string ua = proc_unit(pa), ub = proc_unit(pb);
    if (ua != ub) return ua < ub;
    const auto la = source_point(file->src, pa->loc).loc, lb = source_point(file->src, pb->loc).loc;
    if (la.line != lb.line) return la.line < lb.line;
    if (la.col != lb.col) return la.col < lb.col;
    return a < b;
  };

  std::vector<size_t> report_roots;
  if (!selected_proc.empty()) {
    for (size_t i = 0; i < all_procs.size(); i++) {
      if (to_std(all_procs[i]->name) == selected_proc) report_roots.push_back(i);
    }
    if (report_roots.empty()) {
      fprintf(stderr, "coax: stack procedure '%s' was not found\n", selected_proc.c_str());
      return false;
    }
  } else {
    for (size_t i = 0; i < all_procs.size(); i++) {
      const ProcDecl *p = all_procs[i];
      if (p->foreign) continue;
      if ((!c_opts.library && str_eq(p->name, "main")) ||
          (p->root_source && (p->export_c || p->bpf_sec.count != 0)) ||
          p->has_stack_bound) {
        report_roots.push_back(i);
      }
    }
    if (report_roots.empty()) {
      for (size_t i = 0; i < all_procs.size(); i++) {
        if (!all_procs[i]->foreign && all_procs[i]->root_source) report_roots.push_back(i);
      }
    }
    if (report_roots.empty()) {
      for (size_t i = 0; i < all_procs.size(); i++) {
        const ProcDecl *p = all_procs[i];
        if (!p->foreign && (p->export_c || p->bpf_sec.count != 0)) report_roots.push_back(i);
      }
    }
    if (report_roots.empty()) {
      for (size_t i = 0; i < all_procs.size(); i++) {
        if (!all_procs[i]->foreign) report_roots.push_back(i);
      }
    }
  }
  std::sort(report_roots.begin(), report_roots.end(), proc_idx_less);

  std::vector<size_t> bound_roots;
  if (enforce_declared_bounds) {
    for (size_t i = 0; i < all_procs.size(); i++) {
      if (!all_procs[i]->foreign && all_procs[i]->has_stack_bound) bound_roots.push_back(i);
    }
    std::sort(bound_roots.begin(), bound_roots.end(), proc_idx_less);
  }

  std::unordered_set<const ProcDecl *> keep_roots;
  for (size_t r : report_roots) keep_roots.insert(all_procs[r]);
  for (size_t r : bound_roots) keep_roots.insert(all_procs[r]);

  if (!query_cc_stack_meta(&out->cc_meta)) return false;
  out->profile_name = (!c_opts.development || c_opts.optimization > 0) ? "release" : "debug";
  out->opt_flag = "-O" + std::to_string(c_opts.optimization);

  const StackCPlan c_plan = emit_c_for_stack(file, c_opts, keep_roots);
  std::unordered_map<std::string, SuSymbolRecord> su_map;
  if (!compile_and_extract_su(out->cc_meta.command, c_opts, c_plan.c_source, &su_map)) return false;

  auto su_bytes = [&](const std::string &sym) -> int64_t {
    if (sym.empty()) return 0;
    auto it = su_map.find(sym);
    return it == su_map.end() ? 0 : it->second.bytes();
  };
  auto su_dyn = [&](const std::string &sym, std::string *qual = nullptr) -> bool {
    if (sym.empty()) return false;
    auto it = su_map.find(sym);
    if (it == su_map.end() || !it->second.is_dynamic) return false;
    if (qual) *qual = it->second.qualifier;
    return true;
  };
  auto su_present = [&](const std::string &sym) -> bool {
    return !sym.empty() && su_map.count(sym) != 0;
  };

  struct GraphNode {
    const ProcDecl *proc = nullptr;
    bool is_foreign = false;
    bool is_runtime_helper = false;
    bool in_su = false;
    std::string proc_name;
    std::string instance_key;
    std::string c_symbol;
    std::string file;
    int32_t line = 0;
    int32_t col = 0;
    int64_t self_bytes = 0;
    int64_t foreign_wrapper_bytes = 0;
    bool is_dynamic = false;
    std::string dyn_qualifier;
  };

  std::unordered_map<const ProcDecl *, const StackProcCInfo *> cinfo_by_proc;
  for (const StackProcCInfo &ci : c_plan.procs) cinfo_by_proc[ci.proc] = &ci;

  std::vector<GraphNode> gnodes(all_procs.size());
  for (size_t i = 0; i < all_procs.size(); i++) {
    const ProcDecl *p = all_procs[i];
    GraphNode &gn = gnodes[i];
    gn.proc = p;
    gn.is_foreign = p->foreign;
    gn.proc_name = to_std(p->name);
    gn.instance_key = to_std(p->key);
    gn.file = proc_unit(p);
    const auto sp = source_point(file->src, p->loc).loc;
    gn.line = sp.line;
    gn.col = sp.col;

    const StackProcCInfo *ci = nullptr;
    auto cit = cinfo_by_proc.find(p);
    if (cit != cinfo_by_proc.end()) ci = cit->second;

    if (p->foreign) {
      gn.c_symbol = ci ? ci->c_symbol : to_std(p->name);
      const int64_t w_bytes = ci ? su_bytes(ci->wrapper_c_symbol) : 0;
      gn.foreign_wrapper_bytes = w_bytes;
      gn.self_bytes = p->has_stack_bound ? (w_bytes + p->stack_bound) : w_bytes;
      gn.in_su = true;
      if (ci) gn.is_dynamic = su_dyn(ci->wrapper_c_symbol, &gn.dyn_qualifier);
    } else if (c_plan.has_c_main_wrapper && str_eq(p->name, "main")) {
      gn.c_symbol = "main";
      gn.self_bytes = su_bytes("main") + su_bytes(c_plan.main_body_symbol);
      gn.in_su = su_present("main") || su_present(c_plan.main_body_symbol);
      std::string q1, q2;
      const bool d1 = su_dyn("main", &q1);
      const bool d2 = su_dyn(c_plan.main_body_symbol, &q2);
      gn.is_dynamic = d1 || d2;
      gn.dyn_qualifier = d1 ? q1 : q2;
    } else {
      gn.c_symbol = ci ? ci->c_symbol : (p->export_c || p->bpf_sec.count != 0 ? to_std(p->name) : "coax_p_" + to_std(p->name));
      gn.self_bytes = su_bytes(gn.c_symbol);
      gn.in_su = su_present(gn.c_symbol);
      gn.is_dynamic = su_dyn(gn.c_symbol, &gn.dyn_qualifier);
    }
  }

  const std::string entry_canon = file->src->units.empty() ? file->src->path : file->src->units[0]->canonical;
  std::unordered_map<std::string, size_t> helper_to_idx;
  auto ensure_helper_node = [&](const std::string &sym) -> size_t {
    auto it = helper_to_idx.find(sym);
    if (it != helper_to_idx.end()) return it->second;
    const size_t idx = gnodes.size();
    helper_to_idx.emplace(sym, idx);
    GraphNode gn;
    gn.is_runtime_helper = true;
    gn.proc_name = sym;
    gn.c_symbol = sym;
    gn.file = entry_canon;
    gn.line = 0;
    gn.col = 0;
    gn.in_su = su_present(sym);
    gn.self_bytes = su_bytes(sym);
    gn.is_dynamic = su_dyn(sym, &gn.dyn_qualifier);
    gnodes.push_back(std::move(gn));
    return idx;
  };
  for (const auto &[hsym, callees] : c_plan.runtime_helper_edges) {
    ensure_helper_node(hsym);
    for (const std::string &csym : callees) ensure_helper_node(csym);
  }
  for (const StackProcCInfo &ci : c_plan.procs) {
    for (const std::string &hsym : ci.helper_calls) ensure_helper_node(hsym);
  }

  const size_t total_nodes = gnodes.size();
  std::vector<std::vector<size_t>> adj(total_nodes);

  // 1. Coax call edges observed by EffectFacts.
  for (const auto &e : f.edges) {
    if (e.from < 0 || e.to < 0 || (size_t)e.from >= n_ef || (size_t)e.to >= n_ef) continue;
    auto iu = proc_to_idx.find(f.procedures[(size_t)e.from]);
    auto iv = proc_to_idx.find(f.procedures[(size_t)e.to]);
    if (iu != proc_to_idx.end() && iv != proc_to_idx.end()) adj[iu->second].push_back(iv->second);
  }
  // 2. Coax call edges inside #requires / #ensures contract expressions.
  for (size_t i = 0; i < all_procs.size(); i++) {
    const ProcDecl *p = all_procs[i];
    if (p->contracts.count == 0) continue;
    std::function<void(const Expr *)> scan_ce = [&](const Expr *e) {
      if (!e) return;
      if (e->kind == ExprKind::call && e->proc) {
        auto iv = proc_to_idx.find(e->proc);
        if (iv != proc_to_idx.end()) adj[i].push_back(iv->second);
      }
      scan_ce(e->lhs); scan_ce(e->rhs); scan_ce(e->third);
      for (const Expr *a : e->args) scan_ce(a);
      for (const FieldInit &fi : e->fields) scan_ce(fi.value);
    };
    for (const ContractClause &c : p->contracts) scan_ce(c.expr);
  }
  // 3. Synthetic C runtime helper calls from procedures and between runtime helpers.
  for (const StackProcCInfo &ci : c_plan.procs) {
    auto iu = proc_to_idx.find(ci.proc);
    if (iu == proc_to_idx.end()) continue;
    for (const std::string &hsym : ci.helper_calls) adj[iu->second].push_back(helper_to_idx.at(hsym));
  }
  for (const auto &[hsym, callees] : c_plan.runtime_helper_edges) {
    const size_t u = helper_to_idx.at(hsym);
    for (const std::string &csym : callees) adj[u].push_back(helper_to_idx.at(csym));
  }

  auto node_less = [&](size_t a, size_t b) {
    const GraphNode &ga = gnodes[a], &gb = gnodes[b];
    if (ga.is_runtime_helper != gb.is_runtime_helper) return !ga.is_runtime_helper;
    if (ga.proc_name != gb.proc_name) return ga.proc_name < gb.proc_name;
    if (ga.instance_key != gb.instance_key) return ga.instance_key < gb.instance_key;
    if (ga.file != gb.file) return ga.file < gb.file;
    if (ga.line != gb.line) return ga.line < gb.line;
    if (ga.col != gb.col) return ga.col < gb.col;
    return a < b;
  };
  for (size_t u = 0; u < total_nodes; u++) {
    auto &edges = adj[u];
    std::sort(edges.begin(), edges.end(), node_less);
    edges.erase(std::unique(edges.begin(), edges.end()), edges.end());
  }

  auto build_witness_steps = [&](const std::vector<size_t> &raw_path, bool bounded_mode) {
    std::vector<StackWitnessStep> steps;
    int64_t cum = 0;
    for (size_t k = 0; k < raw_path.size(); k++) {
      const size_t u = raw_path[k];
      const GraphNode &gn = gnodes[u];
      if (gn.is_runtime_helper && !gn.in_su && gn.self_bytes == 0 && !gn.is_dynamic) continue;
      int64_t step_self = gn.self_bytes;
      if (bounded_mode && gn.is_foreign && k + 1 < raw_path.size()) {
        // Non-terminal foreign contract wrapper calling a contract helper exceeding native bound.
        step_self = gn.foreign_wrapper_bytes;
      }
      cum += step_self;
      steps.push_back({gn.proc_name, gn.c_symbol, gn.is_foreign ? "foreign" : "coax", gn.file, gn.line, step_self, cum});
    }
    return steps;
  };

  auto shortest_self_cycle = [&](size_t start) -> std::vector<size_t> {
    std::vector<int64_t> parent(total_nodes, -2);
    std::vector<size_t> q;
    for (size_t nxt : adj[start]) {
      if (nxt == start) return {start, start};
      if (parent[nxt] == -2) {
        parent[nxt] = (int64_t)start;
        q.push_back(nxt);
      }
    }
    for (size_t head = 0; head < q.size(); head++) {
      const size_t cur = q[head];
      for (size_t nxt : adj[cur]) {
        if (nxt == start) {
          std::vector<size_t> cyc = {start};
          for (size_t at = cur; at != start; at = (size_t)parent[at]) cyc.push_back(at);
          cyc.push_back(start);
          std::reverse(cyc.begin(), cyc.end());
          return cyc;
        }
        if (parent[nxt] == -2) {
          parent[nxt] = (int64_t)cur;
          q.push_back(nxt);
        }
      }
    }
    return {};
  };

  // Memoized DAG DP for nodes whose transitive closure is bounded.
  std::vector<int8_t> dp_state(total_nodes, 0); // 0 unseen, 1 done
  std::vector<int64_t> dp_bytes(total_nodes, 0);
  std::vector<int64_t> dp_next(total_nodes, -1);

  std::function<int64_t(size_t)> solve_dag = [&](size_t u) -> int64_t {
    if (dp_state[u] == 1) return dp_bytes[u];
    const GraphNode &gn = gnodes[u];
    int64_t best_sub = -1;
    int64_t best_v = -1;
    for (size_t v : adj[u]) {
      const int64_t sub = solve_dag(v);
      // Skip 0-byte inlined synthetic C helpers as terminal steps unless they reach a real frame.
      if (gnodes[v].is_runtime_helper && !gnodes[v].in_su && sub == 0) continue;
      if (best_v == -1 || sub > best_sub || (sub == best_sub && node_less(v, (size_t)best_v))) {
        best_sub = sub;
        best_v = (int64_t)v;
      }
    }
    int64_t total = gn.self_bytes;
    if (gn.is_foreign) {
      const int64_t native_b = gn.proc && gn.proc->has_stack_bound ? gn.proc->stack_bound : 0;
      if (best_v != -1 && best_sub > native_b) {
        total = gn.foreign_wrapper_bytes + best_sub;
      } else {
        total = gn.foreign_wrapper_bytes + native_b;
        best_v = -1;
      }
    } else if (best_v != -1) {
      total = gn.self_bytes + best_sub;
    }
    dp_bytes[u] = total;
    dp_next[u] = best_v;
    dp_state[u] = 1;
    return total;
  };

  auto evaluate_root = [&](size_t root) -> StackRootResult {
    const GraphNode &rn = gnodes[root];
    StackRootResult res;
    res.proc = rn.proc;
    res.proc_name = rn.proc_name;
    res.instance_key = rn.instance_key;
    res.c_symbol = rn.c_symbol;
    res.file = rn.file;
    res.line = rn.line;
    res.has_declared_bound = rn.proc && rn.proc->has_stack_bound;
    res.declared_bound = res.has_declared_bound ? rn.proc->stack_bound : 0;
    res.self_bytes = rn.self_bytes;

    // Deterministic BFS from root.
    std::vector<int64_t> parent(total_nodes, -2);
    std::vector<size_t> dist(total_nodes, 0);
    std::vector<size_t> bfs;
    parent[root] = -1;
    bfs.push_back(root);
    for (size_t head = 0; head < bfs.size(); head++) {
      const size_t u = bfs[head];
      for (size_t v : adj[u]) {
        if (parent[v] == -2) {
          parent[v] = (int64_t)u;
          dist[v] = dist[u] + 1;
          bfs.push_back(v);
        }
      }
    }

    auto path_from_root = [&](size_t target) {
      std::vector<size_t> p;
      for (int64_t at = (int64_t)target; at != -1; at = parent[(size_t)at]) p.push_back((size_t)at);
      std::reverse(p.begin(), p.end());
      return p;
    };

    // 1. Check reachable cycles (shortest total witness chain, tie-breaking deterministically).
    std::vector<size_t> best_cycle_chain;
    size_t best_cycle_len = 0;
    size_t best_cycle_anchor = 0;
    for (size_t u : bfs) {
      std::vector<size_t> cyc = shortest_self_cycle(u);
      if (cyc.empty()) continue;
      const size_t cyc_edges = cyc.size() - 1;
      const size_t total_edges = dist[u] + cyc_edges;
      if (best_cycle_chain.empty() ||
          total_edges < best_cycle_chain.size() - 1 ||
          (total_edges == best_cycle_chain.size() - 1 &&
           (cyc_edges < best_cycle_len || (cyc_edges == best_cycle_len && node_less(u, best_cycle_anchor))))) {
        std::vector<size_t> prefix = path_from_root(u);
        prefix.insert(prefix.end(), cyc.begin() + 1, cyc.end());
        best_cycle_chain = std::move(prefix);
        best_cycle_len = cyc_edges;
        best_cycle_anchor = u;
      }
    }
    if (!best_cycle_chain.empty()) {
      res.status = "recursive";
      if (res.has_declared_bound && !rn.is_foreign) {
        res.has_within_bound = true;
        res.within_bound = false;
      }
      res.witness_chain = build_witness_steps(best_cycle_chain, false);
      std::string cyc_desc;
      for (size_t k = 0; k < res.witness_chain.size(); k++) {
        if (k) cyc_desc += " -> ";
        cyc_desc += res.witness_chain[k].proc;
      }
      res.unbounded_reason = "recursive call cycle: " + cyc_desc;
      return res;
    }

    // 2. Check reachable dynamic stack frames.
    for (size_t u : bfs) {
      if (!gnodes[u].is_dynamic) continue;
      res.status = "dynamic_frame";
      res.dynamic_target_name = gnodes[u].proc_name;
      if (res.has_declared_bound && !rn.is_foreign) {
        res.has_within_bound = true;
        res.within_bound = false;
      }
      res.witness_chain = build_witness_steps(path_from_root(u), false);
      res.unbounded_reason = "dynamic stack frame in '" + gnodes[u].proc_name + "' (" + gnodes[u].dyn_qualifier + ")";
      return res;
    }

    // 3. Check reachable #foreign declarations lacking #stack_bound(bytes).
    for (size_t u : bfs) {
      if (!gnodes[u].is_foreign || (gnodes[u].proc && gnodes[u].proc->has_stack_bound)) continue;
      res.status = "foreign_unbounded";
      res.unbounded_foreign_name = gnodes[u].proc_name;
      if (res.has_declared_bound && !rn.is_foreign) {
        res.has_within_bound = true;
        res.within_bound = false;
      }
      res.witness_chain = build_witness_steps(path_from_root(u), false);
      res.unbounded_reason = "reachable #foreign procedure '" + gnodes[u].proc_name + "' has no #stack_bound(bytes)";
      return res;
    }

    // 4. Acyclic and statically bounded: solve longest-path DAG DP!
    res.status = "bounded";
    res.has_max_total = true;
    res.max_total_bytes = solve_dag(root);
    std::vector<size_t> max_path;
    for (int64_t at = (int64_t)root; at != -1; at = dp_next[(size_t)at]) max_path.push_back((size_t)at);
    res.witness_chain = build_witness_steps(max_path, true);
    if (res.has_declared_bound) {
      res.has_within_bound = true;
      res.within_bound = rn.is_foreign ? true : (res.max_total_bytes <= res.declared_bound);
    }
    return res;
  };

  auto format_chain_bytes = [](const std::vector<StackWitnessStep> &steps) {
    std::string s;
    for (size_t i = 0; i < steps.size(); i++) {
      if (i) s += " -> ";
      s += steps[i].proc + " (" + std::to_string(steps[i].self_bytes) + " B)";
    }
    return s;
  };

  if (enforce_declared_bounds) {
    for (size_t b_idx : bound_roots) {
      const StackRootResult r = evaluate_root(b_idx);
      const ProcDecl *p = r.proc;
      if (r.status == "bounded" && r.max_total_bytes <= r.declared_bound) continue;
      out->bounds_ok = false;
      const std::string chain = format_chain_bytes(r.witness_chain);
      const Loc err_loc = p->stack_bound_loc.line > 0 ? p->stack_bound_loc : p->loc;
      if (r.status == "bounded") {
        error_at(file->src, err_loc, "E0949",
                 "stack bound of '" + r.proc_name + "' exceeded: " + chain + " = " +
                 std::to_string(r.max_total_bytes) + " B > " + std::to_string(r.declared_bound) + " B",
                 "reduce local stack allocations along the witness call chain, pass large aggregates by view ([] T), or raise #stack_bound");
      } else if (r.status == "recursive") {
        error_at(file->src, err_loc, "E0949",
                 "stack bound of '" + r.proc_name + "' (#stack_bound(" + std::to_string(r.declared_bound) +
                 ")) cannot be verified: recursive call cycle " + chain,
                 "replace direct or mutual recursion with a statically bounded loop");
      } else if (r.status == "foreign_unbounded") {
        error_at(file->src, err_loc, "E0949",
                 "stack bound of '" + r.proc_name + "' (#stack_bound(" + std::to_string(r.declared_bound) +
                 ")) cannot be verified: reaches unbounded #foreign procedure '" + r.unbounded_foreign_name +
                 "' without #stack_bound; witness call chain: " + chain,
                 "annotate #foreign declaration '" + r.unbounded_foreign_name + "' with #stack_bound(bytes)");
      } else {
        error_at(file->src, err_loc, "E0949",
                 "stack bound of '" + r.proc_name + "' (#stack_bound(" + std::to_string(r.declared_bound) +
                 ")) cannot be verified: dynamic stack frame in '" + r.dynamic_target_name +
                 "'; witness call chain: " + chain,
                 "replace dynamic stack allocations with fixed-size arrays or caller-owned scratch views");
      }
    }
    if (!out->bounds_ok) return false;
  }

  out->roots.reserve(report_roots.size());
  for (size_t r_idx : report_roots) {
    out->roots.push_back(evaluate_root(r_idx));
  }
  return true;
}
} // namespace

static bool stack_bound_verify(const Source *, const File *file, const EmitOptions &opts) {
  if (!file->has_stack_bounds) return true;
  bool any_coax_bound = false;
  for (const ProcDecl *p : file->procs) {
    if (!p->foreign && !p->check_unit && p->has_stack_bound) { any_coax_bound = true; break; }
  }
  if (!any_coax_bound) return true;
  StackAnalysisOutput analysis;
  const bool ok = analyze_stack_graph(file, opts, /*match_build_defaults=*/false, "", /*enforce_declared_bounds=*/true, &analysis);
  if (!ok && g_error_count > 0 && !g_json_errors) {
    fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");
  }
  return ok;
}

static bool stack_report(const Source *, const File *file, const EmitOptions &opts,
                         const std::string &selected, const std::string &compiler_sha, std::string *text) {
  StackAnalysisOutput analysis;
  if (!analyze_stack_graph(file, opts, /*match_build_defaults=*/true, selected, /*enforce_declared_bounds=*/true, &analysis)) {
    if (g_error_count > 0 && !g_json_errors) {
      fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");
    }
    return false;
  }

  size_t bounded_count = 0, recursive_count = 0, dynamic_count = 0, foreign_unbounded_count = 0, violated_count = 0;
  for (const StackRootResult &r : analysis.roots) {
    if (r.status == "bounded") bounded_count++;
    else if (r.status == "recursive") recursive_count++;
    else if (r.status == "dynamic_frame") dynamic_count++;
    else if (r.status == "foreign_unbounded") foreign_unbounded_count++;
    if (r.has_within_bound && !r.within_bound) violated_count++;
  }

  std::string out = "{\"schema\":\"coax.stack.v1\",\"compiler\":{\"version\":" + json_string(COAX_RELEASE_VERSION) +
                    ",\"sha256\":" + (compiler_sha.empty() ? std::string("null") : json_string(compiler_sha)) +
                    "},\"cc\":{\"command\":" + json_string(analysis.cc_meta.command) +
                    ",\"version\":" + json_string(analysis.cc_meta.version) +
                    ",\"profile\":" + json_string(analysis.profile_name) +
                    ",\"opt_flag\":" + json_string(analysis.opt_flag) +
                    "},\"target\":" + json_string(analysis.cc_meta.target) + ",\"roots\":[";
  for (size_t i = 0; i < analysis.roots.size(); i++) {
    const StackRootResult &r = analysis.roots[i];
    if (i) out += ",";
    out += "{\"proc\":" + json_string(r.proc_name) +
           ",\"instance_key\":" + json_string(r.instance_key) +
           ",\"c_symbol\":" + json_string(r.c_symbol) +
           ",\"file\":" + json_string(r.file) +
           ",\"line\":" + std::to_string(r.line) +
           ",\"declared_stack_bound\":" + (r.has_declared_bound ? std::to_string(r.declared_bound) : std::string("null")) +
           ",\"status\":" + json_string(r.status) +
           ",\"self_bytes\":" + std::to_string(r.self_bytes) +
           ",\"max_total_bytes\":" + (r.has_max_total ? std::to_string(r.max_total_bytes) : std::string("null")) +
           ",\"within_bound\":" + (r.has_within_bound ? std::string(r.within_bound ? "true" : "false") : std::string("null")) +
           ",\"unbounded_reason\":" + (r.unbounded_reason.empty() ? std::string("null") : json_string(r.unbounded_reason)) +
           ",\"witness_chain\":[";
    for (size_t k = 0; k < r.witness_chain.size(); k++) {
      const StackWitnessStep &w = r.witness_chain[k];
      if (k) out += ",";
      out += "{\"proc\":" + json_string(w.proc) +
             ",\"c_symbol\":" + json_string(w.c_symbol) +
             ",\"kind\":" + json_string(w.kind) +
             ",\"file\":" + json_string(w.file) +
             ",\"line\":" + std::to_string(w.line) +
             ",\"self_bytes\":" + std::to_string(w.self_bytes) +
             ",\"cumulative_bytes\":" + std::to_string(w.cumulative_bytes) + "}";
    }
    out += "]}";
  }
  out += "],\"summary\":{\"root_count\":" + std::to_string(analysis.roots.size()) +
         ",\"bounded_count\":" + std::to_string(bounded_count) +
         ",\"recursive_count\":" + std::to_string(recursive_count) +
         ",\"dynamic_frame_count\":" + std::to_string(dynamic_count) +
         ",\"foreign_unbounded_count\":" + std::to_string(foreign_unbounded_count) +
         ",\"violated_bound_count\":" + std::to_string(violated_count) + "}}\n";
  *text = std::move(out);
  return true;
}
} // namespace coax
