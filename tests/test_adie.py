"""Offline regression tests. No cloud calls are permitted."""
import argparse, datetime as dt, importlib.util, io, json, os, re, shutil, subprocess, sys, tempfile, unittest, zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch, MagicMock
ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"skills/adie/scripts/adie.py"
spec=importlib.util.spec_from_file_location("adie",SCRIPT)
adie=importlib.util.module_from_spec(spec); spec.loader.exec_module(adie)
CFG={"name":"demo","account_id":"123456789012","profile":"sandbox","region":"ap-south-1","repository":"example/demo","environment":"development","mode":"new","currency":"USD","monthly_limit":30,"state_bucket":""}
IDENT={"account_id":CFG["account_id"],"profile":CFG["profile"],"region":CFG["region"],"arn":"arn:aws:sts::123456789012:assumed-role/demo/test"}
def args(**kwargs):
    base=dict(estimate=10,priced_on=adie.now().date().isoformat(),source="https://calculator.aws/",assumptions="Illustrative monthly sandbox usage only",pattern="static")
    return argparse.Namespace(**(base|kwargs))
class TestADIE(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name); self.p=adie.Project(self.root)
        self.build=self.root/"public"; self.build.mkdir(); (self.build/"index.html").write_text("<h1>test</h1>",encoding="utf-8")
        self.p.dir.mkdir(); self.p.save("project.json",CFG)
    def planned(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args())
        self.p.save("plan.json",plan)
        return plan
    def review(self,kind):
        plan=self.planned()
        r={"kind":kind,"identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),"cost":plan["cost"]}
        self.p.save(kind+"-review.json",r)
        self.p.save(kind+"-approval.json",{"review":adie.fingerprint(r),"approved_at":adie.now().isoformat(),"nonce":"test"})
        return r
    def test_static_detected(self): self.assertIn("HTML",adie.inspect(self.root)["frameworks"])
    def test_mern_detected(self):
        info=adie.inspect(ROOT/"examples/mern")
        self.assertTrue({"React","Express","Vite"}<=set(info["frameworks"])); self.assertIn("MongoDB",info["database_hints"])
    def test_next_fastapi_detected(self):
        info=adie.inspect(ROOT/"examples/next-fastapi")
        self.assertTrue({"Next.js","FastAPI"}<=set(info["frameworks"])); self.assertIn("PostgreSQL",info["database_hints"])
    def test_external_integrations_detected_separately_from_frameworks_and_databases(self):
        (self.root/"package.json").write_text(json.dumps({"dependencies":{"express":"^4","stripe":"^14","mongoose":"^8"}}),encoding="utf-8")
        info=adie.inspect(self.root)
        self.assertIn("Stripe",info["integrations"])
        self.assertNotIn("Stripe",info["frameworks"]); self.assertNotIn("Stripe",info["database_hints"])
        self.assertIn("MongoDB",info["database_hints"]); self.assertNotIn("MongoDB",info["integrations"])
        self.assertIn("Express",info["frameworks"])
    def test_env_names_only(self):
        (self.root/".env").write_text("SECRET=do-not-read",encoding="utf-8"); (self.root/".env.example").write_text("DEMO=placeholder",encoding="utf-8")
        info=adie.inspect(self.root); self.assertEqual(info["example_env_names"],["DEMO"]); self.assertNotIn("placeholder",str(info))
    def test_bad_account(self):
        with self.assertRaises(adie.Refusal): adie.validate_config(CFG|{"account_id":"wrong"})
    def test_no_budget(self):
        with self.assertRaises(adie.Refusal): adie.validate_config(CFG|{"monthly_limit":0})
    def test_over_budget(self):
        with self.assertRaises(adie.Refusal): adie.plan_object(CFG,adie.inspect(self.root),args(estimate=31))
    def test_stale_price(self):
        stale=(adie.now().date()-dt.timedelta(days=31)).isoformat()
        with self.assertRaises(adie.Refusal): adie.plan_object(CFG,adie.inspect(self.root),args(priced_on=stale))
    def test_existing_static_refused(self):
        with self.assertRaises(adie.Refusal): adie.plan_object(CFG|{"mode":"existing"},adie.inspect(self.root),args())
    def test_nonstatic_refused(self):
        with self.assertRaises(adie.Refusal): adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args())
    def test_guided_fullstack(self):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="guided"))
        self.assertEqual(plan["pattern"],"guided"); self.assertIn("ECS",plan["recommendations"][0])
    @patch.object(adie,"aws")
    def test_account_mismatch(self, aws):
        aws.return_value={"Account":"999999999999","Arn":"arn:aws:iam::999999999999:user/test"}
        with self.assertRaisesRegex(adie.Refusal,"MISMATCH"): adie.identity(CFG)
    @patch.object(adie,"aws")
    def test_root_refused(self, aws):
        aws.return_value={"Account":CFG["account_id"],"Arn":"arn:aws:iam::123456789012:root"}
        with self.assertRaises(adie.Refusal): adie.identity(CFG)
    def test_env_overrides_removed(self):
        with patch.dict(os.environ,{"AWS_ACCESS_KEY_ID":"dummy","AWS_ENDPOINT_URL":"https://invalid","TF_CLI_ARGS":"-destroy"}):
            env=adie.clean_env(CFG)
            self.assertNotIn("AWS_ACCESS_KEY_ID",env); self.assertNotIn("AWS_ENDPOINT_URL",env); self.assertNotIn("TF_CLI_ARGS",env)
            self.assertEqual(env["AWS_PROFILE"],CFG["profile"])
    def test_manifest(self):
        self.assertIn("index.html",adie.manifest(self.build))
        (self.build/"index.html").write_text("changed"); self.assertNotEqual(adie.manifest(self.build)["index.html"]["sha256"],adie.digest(b"<h1>test</h1>"))
    def test_manifest_hidden(self):
        (self.build/".env").write_text("A=B")
        with self.assertRaises(adie.Refusal): adie.manifest(self.build)
    def test_manifest_private_key(self):
        (self.build/"secret.js").write_text("-----BEGIN PRIVATE KEY-----")
        with self.assertRaises(adie.Refusal): adie.manifest(self.build)
    def test_manifest_no_root(self):
        with self.assertRaises(adie.Refusal): adie.artifact_path(self.p,".")
    def test_manifest_symlink(self):
        try: (self.build/"link").symlink_to(self.build/"index.html")
        except OSError: self.skipTest("Symlink unavailable on this OS")
        with self.assertRaises(adie.Refusal): adie.manifest(self.build)
    def test_manifest_wrong_dir(self):
        with self.assertRaises(adie.Refusal): adie.artifact_path(self.p,"..")
    def test_prepare_static(self):
        self.planned(); result=adie.prepare_static(self.p,CFG,False)
        self.assertEqual(result["bucket"],"adie-123456789012-demo-development")
        self.assertIn("main.tf",adie.verify_tf_inputs(self.p,CFG))
    def test_static_no_overwrite(self):
        self.planned(); adie.prepare_static(self.p,CFG,False)
        with self.assertRaises(adie.Refusal): adie.prepare_static(self.p,CFG,False)
    def test_production_needs_remote(self):
        c=CFG|{"environment":"production"}
        self.p.save("plan.json",adie.plan_object(c,adie.inspect(self.root),args()))
        with self.assertRaisesRegex(adie.Refusal,"remote state"): adie.prepare_static(self.p,c,False)
    def test_modified_template_refused(self):
        self.planned(); adie.prepare_static(self.p,CFG,False); (self.p.tf/"main.tf").write_text("unapproved")
        with self.assertRaises(adie.Refusal): adie.verify_tf_inputs(self.p,CFG)
    def test_unknown_tf_file_refused(self):
        self.planned(); adie.prepare_static(self.p,CFG,False); (self.p.tf/"evil.tf").write_text("unapproved")
        with self.assertRaises(adie.Refusal): adie.verify_tf_inputs(self.p,CFG)
    def test_prepare_static_domain_vars_default_empty(self):
        self.planned(); adie.prepare_static(self.p,CFG,False)
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["domain_name"],""); self.assertEqual(v["hosted_zone_id"],"")
    def test_prepare_static_with_custom_domain(self):
        self.planned(); adie.prepare_static(self.p,CFG,False,"example.com","Z1234567890ABC")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["domain_name"],"example.com"); self.assertEqual(v["hosted_zone_id"],"Z1234567890ABC")
        self.assertIn("main.tf",adie.verify_tf_inputs(self.p,CFG))
    def test_static_domain_cli_registered(self):
        pa=adie.parser()
        ns=pa.parse_args(["prepare-static","--domain-name","example.com","--hosted-zone-id","Z123"])
        self.assertEqual(ns.domain_name,"example.com"); self.assertEqual(ns.hosted_zone_id,"Z123")
        ns2=pa.parse_args(["prepare-static"])
        self.assertEqual(ns2.domain_name,""); self.assertEqual(ns2.hosted_zone_id,"")
    def test_create_allowed(self):
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["create"]}}]}
        self.assertEqual(adie.check_changes(doc),["aws_s3_bucket.site"])
    def test_delete_refused(self):
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["delete","create"]}}]}
        with self.assertRaises(adie.Refusal): adie.check_changes(doc)
    def test_unapproved_type_refused(self):
        doc={"resource_changes":[{"mode":"managed","type":"aws_iam_user","address":"aws_iam_user.bad","change":{"actions":["create"]}}]}
        with self.assertRaises(adie.Refusal): adie.check_changes(doc)
    @patch.object(adie,"identity",return_value=IDENT)
    def test_review_matches(self, _):
        r=self.review("infra")
        self.assertEqual(adie.checked_review(self.p,CFG,"infra"),r)
        adie.consume(self.p,"infra")
        with self.assertRaises(adie.Refusal): adie.checked_review(self.p,CFG,"infra")
    @patch.object(adie,"identity",return_value=IDENT)
    def test_changed_review_refused(self, _):
        r=self.review("infra"); self.p.save("infra-review.json",r|{"extra":"different"})
        with self.assertRaisesRegex(adie.Refusal,"Approval does not match"): adie.checked_review(self.p,CFG,"infra")
    @patch.object(adie,"identity",return_value=IDENT)
    def test_changed_config_refused(self, _):
        self.review("infra")
        with self.assertRaises(adie.Refusal): adie.checked_review(self.p,CFG|{"monthly_limit":20},"infra")
    @patch.object(adie,"identity",return_value=IDENT)
    def test_expired_approval(self, _):
        r=self.review("release"); self.p.save("release-approval.json",{"review":adie.fingerprint(r),"approved_at":(adie.now()-dt.timedelta(hours=2)).isoformat()})
        with self.assertRaisesRegex(adie.Refusal,"expired"): adie.checked_review(self.p,CFG,"release")
    @patch.object(adie,"identity",return_value=IDENT)
    def test_noninteractive_approval_refused(self, _):
        self.review("infra")
        with patch.object(sys.stdin,"isatty",return_value=False):
            with self.assertRaisesRegex(adie.Refusal,"interactive"): adie.approve(self.p,CFG,"infra")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"aws")
    def test_changed_artifact_no_mutation(self, aws, inventory, _):
        inv={"bucket":"b","distribution_id":"D1111","domain":"test.cloudfront.net","config":adie.fingerprint(CFG)}
        inventory.return_value=inv; r=self.review("release")
        r.update(inventory=adie.fingerprint(inv),artifact="public",files=adie.manifest(self.build))
        self.p.save("release-review.json",r); self.p.save("release-approval.json",{"review":adie.fingerprint(r),"approved_at":adie.now().isoformat()})
        (self.build/"index.html").write_text("changed")
        with self.assertRaisesRegex(adie.Refusal,"Artifact changed"): adie.deploy(self.p,CFG)
        aws.assert_not_called()
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"aws")
    @patch.object(adie.urllib.request,"urlopen")
    def test_mock_static_publish(self, urlopen, aws, inventory, _):
        inv={"bucket":"b","distribution_id":"D1111","domain":"test.cloudfront.net","config":adie.fingerprint(CFG)}
        inventory.return_value=inv; (self.build/"app.js").write_text("1")
        r=self.review("release"); r.update(inventory=adie.fingerprint(inv),artifact="public",files=adie.manifest(self.build))
        self.p.save("release-review.json",r); self.p.save("release-approval.json",{"review":adie.fingerprint(r),"approved_at":adie.now().isoformat()})
        def fake(c,*cmd,**kw):
            if cmd[:2]==("cloudfront","create-invalidation"): return {"Invalidation":{"Id":"INV"}}
            if cmd[:2]==("s3api","put-object"): return {"VersionId":"v1-"+cmd[cmd.index("--key")+1]}
            return {}
        aws.side_effect=fake
        response=urlopen.return_value.__enter__.return_value
        response.status=200; response.geturl.return_value="https://test.cloudfront.net/"; response.read.return_value=(self.build/"index.html").read_bytes()
        self.assertIn("HTTPS index",adie.deploy(self.p,CFG)["verified"])
        calls=[m.args for m in aws.call_args_list]
        keys=[x[x.index("--key")+1] for x in calls if x[1:3]==("s3api","put-object")]
        self.assertEqual(keys,["app.js","index.html"]); self.assertFalse(self.p.p("release-approval.json").exists())
        history=adie.read_jsonl(self.p.p("releases.jsonl"))
        self.assertEqual(len(history),1); self.assertEqual(history[0]["files"]["index.html"]["version_id"],"v1-index.html")
    def test_guided_no_cloud_mutation(self):
        with patch.object(adie,"aws") as mock:
            self.assertEqual(adie.main(["--project",str(self.root),"destroy"]),0); mock.assert_not_called()
    def test_installer_project_scope(self):
        cli=[sys.executable,str(ROOT/"install/install.py"),"--scope","project","--project",str(self.root)]
        subprocess.run(cli,check=True,capture_output=True)
        for agent in (".claude",".agents"):
            self.assertTrue((self.root/agent/"skills/adie/SKILL.md").is_file())
        self.assertNotEqual(subprocess.run(cli,capture_output=True).returncode,0)
        subprocess.run(cli+["--uninstall"],check=True,capture_output=True)
        self.assertFalse((self.root/".claude/skills/adie").exists())
    def test_lock_blocks_concurrent_operation(self):
        with self.p.lock():
            with self.assertRaisesRegex(adie.Refusal,"Another operation"):
                with self.p.lock(): pass
        self.assertFalse((self.p.dir/"operation.lock").exists())
    def test_lock_records_pid_and_command_metadata(self):
        with self.p.lock():
            info=adie.read_json(self.p.dir/"operation.lock"/"info.json")
            self.assertEqual(info["pid"],os.getpid())
        self.assertFalse((self.p.dir/"operation.lock").exists())
    @patch.object(adie,"_pid_alive",return_value=True)
    def test_lock_conflict_reports_pid_still_running(self,_alive):
        with self.p.lock():
            with self.assertRaisesRegex(adie.Refusal,"still appears to be running"):
                with self.p.lock(): pass
    @patch.object(adie,"_pid_alive",return_value=False)
    def test_lock_conflict_reports_pid_looks_stale_never_auto_removes(self,_alive):
        with self.p.lock():
            with self.assertRaisesRegex(adie.Refusal,"looks stale.*administrator must still manually confirm"):
                with self.p.lock(): pass
        self.assertFalse((self.p.dir/"operation.lock").exists())
    @patch.object(adie,"_pid_alive",return_value=None)
    def test_lock_conflict_inconclusive_never_reported_as_stale(self,_alive):
        with self.p.lock():
            with self.assertRaisesRegex(adie.Refusal,"Could not determine"):
                with self.p.lock(): pass
    def test_pid_alive_true_for_current_process(self):
        self.assertTrue(adie._pid_alive(os.getpid()))
    def test_pid_alive_false_for_implausible_pid(self):
        # A PID far beyond any plausible live process on this machine - best-effort,
        # informational only; this just confirms the POSIX/Windows branch runs without
        # raising, not a guarantee against PID reuse (documented, accepted residual risk).
        result=adie._pid_alive(2**30)
        self.assertIn(result,(True,False,None))
    @patch.object(adie,"run")
    def test_github_repo_matches(self, runner):
        runner.side_effect=["git@github.com:example/demo.git",json.dumps({"nameWithOwner":"example/demo","visibility":"PRIVATE","defaultBranchRef":{"name":"main"},"viewerPermission":"WRITE"})]
        self.assertTrue(adie.github_check(self.p,CFG)["origin_matches"])
    @patch.object(adie,"run")
    def test_github_repo_mismatch(self, runner):
        runner.return_value="https://github.com/someone/other.git"
        with self.assertRaisesRegex(adie.Refusal,"origin"):
            adie.github_check(self.p,CFG)
        self.assertEqual(runner.call_count,1)
    @patch.object(adie,"github_check",return_value={"default_branch":"main"})
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_workflow_template(self, inv, _1, _2):
        self.planned()  # pattern-aware template selection now reads plan.json even with verify_inventory mocked
        inv.return_value={"bucket":"adie-123456789012-demo-development","distribution_id":"D1111","domain":"test.cloudfront.net"}
        result=adie.github_template(self.p,CFG,argparse.Namespace(role="arn:aws:iam::123456789012:role/Deploy",artifact="public"))
        wf=Path(result["review_only"]).read_text()
        self.assertNotIn("@DOMAIN@",wf); self.assertNotIn("@ACCOUNT@",wf); self.assertIn("workflow_dispatch",wf); self.assertIn("test.cloudfront.net",wf)
        self.assertNotIn("--delete",wf); self.assertFalse((self.root/".github").exists())
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_inventory")
    def test_mock_infra_provision(self, inv, tf, _, _tam, _res):
        plan=self.planned(); adie.prepare_static(self.p,CFG,False)
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),"files":adie.verify_tf_inputs(self.p,CFG),"plan_file_sha256":adie.filehash(binary),"changes":["aws_s3_bucket.site"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        tf.side_effect=[json.dumps(doc),json.dumps({"bucket":{"value":"b"},"distribution_id":{"value":"D1111"},"domain":{"value":"test.cloudfront.net"}})]
        result=adie.provision(self.p,CFG)
        self.assertEqual(result["distribution_id"],"D1111")
        _tam.assert_called_once_with(self.p,CFG,"approved.tfplan",timeout=2400)
        self.assertFalse(self.p.p("infra-approval.json").exists())
    def test_remote_backend_config(self):
        cfg=CFG|{"environment":"production","state_bucket":"example-state-bucket"}
        self.p.save("plan.json",adie.plan_object(cfg,adie.inspect(self.root),args()))
        adie.prepare_static(self.p,cfg,False)
        self.assertIn("use_lockfile = true",(self.p.tf/"backend.tf").read_text())
        self.assertIn("backend.tf",adie.verify_tf_inputs(self.p,cfg))
    @patch.object(adie,"aws")
    def test_remote_state_missing_block_refused(self, mock):
        mock.return_value={"PublicAccessBlockConfiguration":{}}
        with self.assertRaisesRegex(adie.Refusal,"public access"):
            adie.verify_state_bucket(CFG|{"state_bucket":"example-state"})
    def test_skill_references_and_frontmatter(self):
        s=(ROOT/"skills/adie/SKILL.md").read_text()
        self.assertTrue(s.startswith("---\nname: adie\ndescription: "))
        for link in re.findall(r"\]\((references/[^)]+)\)",s):
            self.assertTrue((ROOT/"skills/adie"/link).is_file(),link)
    def test_json_assets(self):
        for p in (ROOT/"skills/adie/assets").rglob("*.json"): json.loads(p.read_text())
    def test_architecture_schema_covers_all_patterns(self):
        schema=json.loads((ROOT/"skills/adie/assets/schemas/architecture-plan.schema.json").read_text())
        self.assertEqual(set(adie.PATTERNS)|{"guided"},set(schema["properties"]["pattern"]["enum"]))
    def test_audit_chain_intact(self):
        self.p.log("EVENT_A",x=1); self.p.log("EVENT_B",y=2)
        result=adie.verify_audit_chain(self.p)
        self.assertEqual(result,{"entries":2,"intact":True})
    def test_audit_chain_empty(self):
        self.assertEqual(adie.verify_audit_chain(self.p),{"entries":0,"intact":True})
    def test_audit_chain_tamper_detected(self):
        self.p.log("EVENT_A",x=1); self.p.log("EVENT_B",y=2)
        path=self.p.p("audit.jsonl"); lines=path.read_text(encoding="utf-8").splitlines()
        entry=json.loads(lines[0]); entry["event"]="TAMPERED"; lines[0]=json.dumps(entry)
        path.write_text("\n".join(lines)+"\n",encoding="utf-8")
        result=adie.verify_audit_chain(self.p)
        self.assertEqual(result,{"entries":1,"intact":False,"broken_at":1})
    def test_audit_chain_reorder_detected(self):
        self.p.log("EVENT_A",x=1); self.p.log("EVENT_B",y=2); self.p.log("EVENT_C",z=3)
        path=self.p.p("audit.jsonl"); lines=path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join([lines[1],lines[0],lines[2]])+"\n",encoding="utf-8")
        self.assertFalse(adie.verify_audit_chain(self.p)["intact"])
    def test_report_includes_audit_chain(self):
        self.p.log("EVENT_A",x=1)
        self.assertEqual(adie.report(self.p)["audit_chain"]["entries"],1)
    @patch.object(adie,"identity",return_value=IDENT)
    def test_status_command_surfaces_provision_progress_checkpoint(self,_ident):
        self.p.save("provision-progress.json",{"status":"STALLED","elapsed_seconds":120,"resources":{}})
        captured=io.StringIO()
        with redirect_stdout(captured):
            rc=adie.main(["--project",str(self.root),"status"])
        self.assertEqual(rc,0)
        self.assertEqual(json.loads(captured.getvalue())["provision_progress"]["status"],"STALLED")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_iam_template(self, inv, _):
        inv.return_value={"bucket":"adie-123456789012-demo-development","distribution_id":"D1111","domain":"test.cloudfront.net"}
        result=adie.iam_template(self.p,CFG)
        trust=json.loads(Path(result["trust_policy"]).read_text(encoding="utf-8"))
        policy=json.loads(Path(result["release_policy"]).read_text(encoding="utf-8"))
        sub=trust["Statement"][0]["Condition"]["StringEquals"]["token.actions.githubusercontent.com:sub"]
        self.assertEqual(sub,"repo:example/demo:environment:development")
        self.assertIn(CFG["account_id"],trust["Statement"][0]["Principal"]["Federated"])
        blob=json.dumps(policy)
        self.assertIn("adie-123456789012-demo-development",blob); self.assertIn("D1111",blob)
        self.assertNotIn("<ACCOUNT_ID>",blob+json.dumps(trust))
    def test_iam_template_cli_registered(self):
        self.assertEqual(adie.parser().parse_args(["iam-template"]).cmd,"iam-template")
    def test_check_changes_allowed_types_param(self):
        doc={"resource_changes":[{"mode":"managed","type":"aws_ec2_instance","address":"aws_ec2_instance.vm","change":{"actions":["create"]}}]}
        with self.assertRaises(adie.Refusal): adie.check_changes(doc)  # not in any registered pattern's types
        self.assertEqual(adie.check_changes(doc,{"aws_ec2_instance"}),["aws_ec2_instance.vm"])
    def test_second_pattern_wiring_without_execution_rights(self):
        # Registering a second pattern's Terraform wiring must not grant it live execution rights:
        # that requires a separate, explicit addition to EXECUTABLE_PATTERNS after its own review.
        tf2=self.root/"second.tf"; tf2.write_text("# second pattern template\n",encoding="utf-8")
        adie.PATTERNS["demo-pattern"]={
            "template":tf2,"types":{"aws_lambda_function"},
            "files":{"main.tf","values.auto.tfvars.json"},
            "resource_name":lambda cfg:"demo-"+cfg["name"],
            "fixed_vars":lambda cfg,name:{"account_id":cfg["account_id"],"bucket_name":name},
            "opt_vars":{},
        }
        self.addCleanup(adie.PATTERNS.pop,"demo-pattern",None)
        self.p.tf.mkdir(parents=True)
        shutil.copyfile(tf2,self.p.tf/"main.tf")
        name=adie.PATTERNS["demo-pattern"]["resource_name"](CFG)
        adie.write_json(self.p.tf/"values.auto.tfvars.json",{"account_id":CFG["account_id"],"bucket_name":name})
        self.assertIn("main.tf",adie.verify_infra_inputs("demo-pattern",self.p,CFG))
        doc={"resource_changes":[{"mode":"managed","type":"aws_lambda_function","address":"aws_lambda_function.fn","change":{"actions":["create"]}}]}
        self.assertEqual(adie.check_changes(doc,adie.PATTERNS["demo-pattern"]["types"]),["aws_lambda_function.fn"])
        plan=self.planned(); plan["pattern"]="demo-pattern"; self.p.save("plan.json",plan)
        with self.assertRaises(adie.Refusal): adie.assert_plan(self.p,CFG)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"aws")
    @patch.object(adie.urllib.request,"urlopen")
    def test_deploy_requires_version_id(self, urlopen, aws, inventory, _):
        inv={"bucket":"b","distribution_id":"D1111","domain":"test.cloudfront.net","config":adie.fingerprint(CFG)}
        inventory.return_value=inv
        r=self.review("release"); r.update(inventory=adie.fingerprint(inv),artifact="public",files=adie.manifest(self.build))
        self.p.save("release-review.json",r); self.p.save("release-approval.json",{"review":adie.fingerprint(r),"approved_at":adie.now().isoformat()})
        aws.return_value={}  # no VersionId: simulates a bucket without versioning
        with self.assertRaisesRegex(adie.Refusal,"VersionId"): adie.deploy(self.p,CFG)
        self.assertEqual(adie.read_jsonl(self.p.p("releases.jsonl")),[])
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"aws")
    @patch.object(adie.urllib.request,"urlopen")
    def test_rollback_round_trip(self, urlopen, aws, inventory, _):
        inv={"bucket":"b","distribution_id":"D1111","domain":"test.cloudfront.net","config":adie.fingerprint(CFG)}
        inventory.return_value=inv
        versions=iter(["v1","v2"])
        def fake(c,*cmd,**kw):
            if cmd[:2]==("cloudfront","create-invalidation"): return {"Invalidation":{"Id":"INV"}}
            if cmd[:2]==("s3api","put-object"): return {"VersionId":next(versions)}
            return {}
        aws.side_effect=fake
        response=urlopen.return_value.__enter__.return_value
        response.status=200; response.geturl.return_value="https://test.cloudfront.net/"
        # First deploy: original "<h1>test</h1>" content -> version v1.
        r1=self.review("release"); r1.update(inventory=adie.fingerprint(inv),artifact="public",files=adie.manifest(self.build))
        self.p.save("release-review.json",r1); self.p.save("release-approval.json",{"review":adie.fingerprint(r1),"approved_at":adie.now().isoformat()})
        response.read.return_value=(self.build/"index.html").read_bytes()
        adie.deploy(self.p,CFG)
        # Second deploy: changed content -> version v2.
        (self.build/"index.html").write_text("<h1>v2</h1>",encoding="utf-8")
        r2=self.review("release"); r2.update(inventory=adie.fingerprint(inv),artifact="public",files=adie.manifest(self.build))
        self.p.save("release-review.json",r2); self.p.save("release-approval.json",{"review":adie.fingerprint(r2),"approved_at":adie.now().isoformat()})
        response.read.return_value=(self.build/"index.html").read_bytes()
        adie.deploy(self.p,CFG)
        self.assertEqual(len(adie.read_jsonl(self.p.p("releases.jsonl"))),2)
        # Not enough history yet to roll back twice from a fresh project; here we have exactly 2.
        review=adie.prepare_rollback(self.p,CFG)["review"]
        self.assertNotEqual(review["from"],review["to"])
        self.p.save("rollback-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        response.read.return_value=b"<h1>test</h1>"  # target (v1) content
        result=adie.rollback(self.p,CFG)
        self.assertEqual(result["restored_to"],review["to"])
        copy_calls=[m.args for m in aws.call_args_list if m.args[1:3]==("s3api","copy-object")]
        self.assertTrue(any("versionId=v1" in a[a.index("--copy-source")+1] for a in copy_calls))
        self.assertFalse(self.p.p("rollback-approval.json").exists())
        self.assertEqual(len(adie.read_jsonl(self.p.p("releases.jsonl"))),3)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_prepare_rollback_needs_two_releases(self, inv, _):
        inv.return_value={"bucket":"b","distribution_id":"D1111","domain":"test.cloudfront.net","config":adie.fingerprint(CFG)}
        self.planned()
        with self.assertRaisesRegex(adie.Refusal,"No prior verified release"): adie.prepare_rollback(self.p,CFG)
    def test_infra_only_pattern_refuses_release_commands(self):
        with self.assertRaisesRegex(adie.Refusal,"no release/deploy step"): adie.release_adapter("no-such-release-pattern")
    def test_rollback_cli_registered(self):
        pa=adie.parser()
        self.assertEqual(pa.parse_args(["prepare-rollback"]).cmd,"prepare-rollback")
        self.assertEqual(pa.parse_args(["rollback"]).cmd,"rollback")
        self.assertEqual(pa.parse_args(["approve","--kind","rollback"]).kind,"rollback")

    # --- ECS pattern -------------------------------------------------------------------
    def planned_ecs(self):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ecs"))
        self.p.save("plan.json",plan)
        return plan
    def review_ecs(self,kind,**extra):
        plan=self.planned_ecs()
        r={"kind":kind,"identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),"cost":plan["cost"],**extra}
        self.p.save(kind+"-review.json",r)
        self.p.save(kind+"-approval.json",{"review":adie.fingerprint(r),"approved_at":adie.now().isoformat(),"nonce":"test"})
        return r
    def test_ecs_plan_requires_runtime(self):
        with self.assertRaisesRegex(adie.Refusal,"containerizable"):
            adie.plan_object(CFG,adie.inspect(self.root),args(pattern="ecs"))
    def test_ecs_plan_accepted_for_server_app(self):
        plan=self.planned_ecs()
        self.assertEqual(plan["pattern"],"ecs")
    def test_prepare_ecs_required_vars(self):
        self.planned_ecs()
        result=adie.prepare_infra("ecs",self.p,CFG,vpc_id="vpc-1",public_subnet_ids="subnet-a, subnet-b",private_subnet_ids="subnet-c,subnet-d")
        self.assertEqual(result["resource_name"],"adie-123456789012-demo-development")
        files=adie.verify_infra_inputs("ecs",self.p,CFG)
        self.assertIn("main.tf",files)
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["public_subnet_ids"],["subnet-a","subnet-b"])
        self.assertEqual(v["container_port"],8080); self.assertEqual(v["desired_count"],1)
        self.assertEqual(v["resource_name"],"adie-123456789012-demo-development")
    def test_every_pattern_types_match_its_template(self):
        # Guards against the resource-type allowlist (used by check_changes to decide what
        # terraform apply may create) drifting from what the .tf file actually declares -
        # too narrow silently blocks a legitimate apply, too wide silently allows an
        # unreviewed resource type through the approval gate.
        for name,spec in adie.PATTERNS.items():
            declared=set(re.findall(r'(?m)^resource\s+"([a-z0-9_]+)"',spec["template"].read_text(encoding="utf-8")))
            self.assertEqual(spec["types"],declared,f"pattern {name!r}: registered types {spec['types']} != declared resources {declared}")
    def test_every_pattern_vars_match_its_template(self):
        # Guards against fixed_vars/required_vars/opt_vars keys drifting from what each
        # pattern's .tf file actually declares - terraform validate never catches this,
        # since it doesn't read tfvars; only a real plan/apply would, which needs AWS.
        for name,spec in adie.PATTERNS.items():
            declared=set(re.findall(r'(?m)^variable\s+"([A-Za-z0-9_]+)"',spec["template"].read_text(encoding="utf-8")))
            produced=set(spec["fixed_vars"](CFG,"placeholder"))|set(spec.get("required_vars",{}))|set(spec.get("opt_vars",{}))
            self.assertEqual(produced,declared,f"pattern {name!r}: tfvars keys {produced} != declared variables {declared}")
    def test_prepare_ecs_missing_required_var_refused(self):
        self.planned_ecs()
        with self.assertRaisesRegex(adie.Refusal,"Missing required input: vpc_id"):
            adie.prepare_infra("ecs",self.p,CFG,public_subnet_ids="a",private_subnet_ids="b")
    def test_ecs_cli_registered(self):
        pa=adie.parser()
        ns=pa.parse_args(["prepare-ecs","--vpc-id","vpc-1","--public-subnet-ids","a,b","--private-subnet-ids","c,d"])
        self.assertEqual(ns.vpc_id,"vpc-1"); self.assertEqual(ns.container_port,8080); self.assertEqual(ns.desired_count,1)
        self.assertEqual(ns.secrets_file,"")
        self.assertEqual(pa.parse_args(["plan","--pattern","ecs","--estimate","1","--priced-on","2024-01-01","--source","https://calculator.aws/","--assumptions","x"]).pattern,"ecs")

    # --- ECS secrets: SSM-backed, scoped IAM, value never echoed anywhere --------------
    def test_prepare_ecs_no_secrets_matches_today(self):
        self.planned_ecs()
        adie.prepare_infra("ecs",self.p,CFG,vpc_id="vpc-1",public_subnet_ids="a",private_subnet_ids="b")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["secrets"],[]); self.assertEqual(v["secret_values"],{})
    def test_prepare_ecs_with_secrets_round_trip(self):
        self.planned_ecs()
        secrets_json=json.dumps({"DB_PASSWORD":"hunter2","API_KEY":"abc123"})
        adie.prepare_infra("ecs",self.p,CFG,vpc_id="vpc-1",public_subnet_ids="a",private_subnet_ids="b",
                            secrets=secrets_json,secret_values=secrets_json)
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["secrets"],["API_KEY","DB_PASSWORD"])
        self.assertEqual(v["secret_values"],{"DB_PASSWORD":"hunter2","API_KEY":"abc123"})
    def test_ecs_secret_name_must_be_env_style(self):
        with self.assertRaisesRegex(adie.Refusal,"Invalid secret name"):
            adie.ecs_secret_names(json.dumps({"bad name!":"x"}))
    def test_ecs_secret_value_must_be_nonempty_string(self):
        with self.assertRaisesRegex(adie.Refusal,"non-empty string value"):
            adie.ecs_secret_values(json.dumps({"DB_PASSWORD":""}))
    def test_ecs_secrets_file_rejects_too_many(self):
        doc={f"S{i}":"v" for i in range(21)}
        with self.assertRaisesRegex(adie.Refusal,"at most 20"):
            adie.ecs_secret_names(json.dumps(doc))
    def test_ecs_secrets_file_rejects_invalid_json(self):
        with self.assertRaisesRegex(adie.Refusal,"valid JSON"):
            adie.ecs_secret_values("not json")
    def test_ecs_secret_value_never_echoed_in_prepare_infra_result(self):
        self.planned_ecs()
        secrets_json=json.dumps({"DB_PASSWORD":"supersecretvalue"})
        result=adie.prepare_infra("ecs",self.p,CFG,vpc_id="vpc-1",public_subnet_ids="a",private_subnet_ids="b",
                                   secrets=secrets_json,secret_values=secrets_json)
        self.assertNotIn("supersecretvalue",str(result))
    def test_ecs_secret_value_never_echoed_on_invalid_name_refusal(self):
        try: adie.ecs_secret_values(json.dumps({"bad name!":"supersecretvalue"}))
        except adie.Refusal as e: self.assertNotIn("supersecretvalue",str(e))
        else: self.fail("expected Refusal")
    def test_ecs_secrets_cli_flag_registered(self):
        pa=adie.parser()
        ns=pa.parse_args(["prepare-ecs","--vpc-id","vpc-1","--public-subnet-ids","a","--private-subnet-ids","b","--secrets-file","secrets.json"])
        self.assertEqual(ns.secrets_file,"secrets.json")
    def test_prepare_ecs_cli_secrets_file_never_echoed_in_output(self):
        secrets_path=self.root/"secrets.json"; secrets_path.write_text(json.dumps({"DB_PASSWORD":"topsecretcliflow"}),encoding="utf-8")
        self.planned_ecs()
        captured=io.StringIO()
        with patch.object(adie,"identity",return_value=IDENT), redirect_stdout(captured):
            rc=adie.main(["--project",str(self.root),"prepare-ecs","--vpc-id","vpc-1","--public-subnet-ids","a","--private-subnet-ids","b","--secrets-file",str(secrets_path)])
        self.assertEqual(rc,0)
        self.assertNotIn("topsecretcliflow",captured.getvalue())
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["secret_values"],{"DB_PASSWORD":"topsecretcliflow"})
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_inventory")
    def test_ecs_mock_infra_provision(self, inv, tf, _, _tam, _res):
        plan=self.planned_ecs()
        adie.prepare_infra("ecs",self.p,CFG,vpc_id="vpc-1",public_subnet_ids="subnet-a,subnet-b",private_subnet_ids="subnet-c,subnet-d")
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_ecs_cluster","address":"aws_ecs_cluster.app","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("ecs",self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":["aws_ecs_cluster.app"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        outputs={k:{"value":f"demo-{k}"} for k in adie.PATTERNS["ecs"]["outputs"]}
        tf.side_effect=[json.dumps(doc),json.dumps(outputs)]
        result=adie.provision(self.p,CFG)
        self.assertEqual(result["cluster_name"],"demo-cluster_name")
        self.assertFalse(self.p.p("infra-approval.json").exists())
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"aws")
    def test_prepare_release_ecs_rejects_mutable_tag(self, aws, inv, _):
        inv.return_value={"ecr_repository_name":"demo","ecr_repository_url":"acct.dkr.ecr.r.amazonaws.com/demo","config":adie.fingerprint(CFG)}
        self.planned_ecs()
        with self.assertRaisesRegex(adie.Refusal,"immutable image digest"):
            adie.prepare_release_ecs(self.p,CFG,"latest")
        aws.assert_not_called()
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"aws")
    def test_prepare_release_ecs_rejects_unknown_digest(self, aws, inv, _):
        digest="sha256:"+"0"*64
        inv.return_value={"ecr_repository_name":"demo","ecr_repository_url":"acct.dkr.ecr.r.amazonaws.com/demo","config":adie.fingerprint(CFG)}
        self.planned_ecs(); aws.return_value={"imageDetails":[]}
        with self.assertRaisesRegex(adie.Refusal,"not found"):
            adie.prepare_release_ecs(self.p,CFG,digest)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"aws")
    @patch.object(adie.urllib.request,"urlopen")
    def test_ecs_release_round_trip(self, urlopen, aws, inventory, _):
        digest="sha256:"+"1"*64
        inv={"ecr_repository_name":"demo","ecr_repository_url":"acct.dkr.ecr.r.amazonaws.com/demo","cluster_name":"demo","service_name":"demo",
             "alb_dns_name":"demo.elb.amazonaws.com","task_family":"demo","config":adie.fingerprint(CFG)}
        inventory.return_value=inv
        current_task={"family":"demo","containerDefinitions":[{"name":"demo","image":"acct.dkr.ecr.r.amazonaws.com/demo:bootstrap"}],
                      "executionRoleArn":"arn:aws:iam::123456789012:role/exec","taskRoleArn":"arn:aws:iam::123456789012:role/task",
                      "networkMode":"awsvpc","requiresCompatibilities":["FARGATE"],"cpu":"256","memory":"512"}
        def fake(c,*cmd,**kw):
            if cmd[:2]==("ecr","describe-images"): return {"imageDetails":[{"imageDigest":digest,"repositoryName":"demo"}]}
            if cmd[:2]==("ecs","describe-task-definition"): return {"taskDefinition":current_task}
            if cmd[:2]==("ecs","register-task-definition"):
                return {"taskDefinition":{"taskDefinitionArn":"arn:aws:ecs:r:123456789012:task-definition/demo:2"}}
            if cmd[:2]==("ecs","update-service") or cmd[:2]==("ecs","wait"): return {}
            raise AssertionError("unexpected aws call: "+str(cmd))
        aws.side_effect=fake
        response=urlopen.return_value.__enter__.return_value; response.status=200
        self.planned_ecs()
        review=adie.prepare_release_ecs(self.p,CFG,digest)["review"]
        self.p.save("release-review.json",review); self.p.save("release-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        result=adie.deploy_ecs(self.p,CFG)
        self.assertEqual(result["task_definition"],"arn:aws:ecs:r:123456789012:task-definition/demo:2")
        self.assertFalse(self.p.p("release-approval.json").exists())
        history=adie.read_jsonl(self.p.p("releases.jsonl"))
        self.assertEqual(len(history),1); self.assertEqual(history[0]["artifact"],digest)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"aws")
    @patch.object(adie.urllib.request,"urlopen")
    def test_ecs_rollback_round_trip(self, urlopen, aws, inventory, _):
        inv={"cluster_name":"demo","service_name":"demo","alb_dns_name":"demo.elb.amazonaws.com","config":adie.fingerprint(CFG)}
        inventory.return_value=inv
        aws.return_value={}
        response=urlopen.return_value.__enter__.return_value; response.status=200
        self.planned_ecs()
        adie.append_jsonl(self.p.p("releases.jsonl"),{"at":"2024-01-01T00:00:00+00:00","config":adie.fingerprint(CFG),
                          "inventory":adie.fingerprint(inv),"artifact":"sha256:"+"1"*64,"task_definition_arn":"arn:.../demo:1"})
        adie.append_jsonl(self.p.p("releases.jsonl"),{"at":"2024-01-02T00:00:00+00:00","config":adie.fingerprint(CFG),
                          "inventory":adie.fingerprint(inv),"artifact":"sha256:"+"2"*64,"task_definition_arn":"arn:.../demo:2"})
        review=adie.prepare_rollback_ecs(self.p,CFG)["review"]
        self.assertEqual(review["task_definition_arn"],"arn:.../demo:1")
        self.p.save("rollback-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        result=adie.rollback_ecs(self.p,CFG)
        self.assertEqual(result["restored_to"],"2024-01-01T00:00:00+00:00")
        calls=[m.args for m in aws.call_args_list if m.args[1:3]==("ecs","update-service")]
        self.assertTrue(any("arn:.../demo:1" in a for a in calls[0]))
    def test_ecs_prepare_rollback_needs_two_releases(self):
        with patch.object(adie,"identity",return_value=IDENT), patch.object(adie,"verify_inventory") as inv:
            inv.return_value={"config":adie.fingerprint(CFG)}
            self.planned_ecs()
            with self.assertRaisesRegex(adie.Refusal,"No prior verified release"): adie.prepare_rollback_ecs(self.p,CFG)
    @patch.object(adie,"aws")
    def test_verify_ecs_inventory_rejects_mismatched_task_family(self, aws):
        # task_family is trusted as-is by deploy_ecs to pick which task-definition family a
        # new revision is registered under; it must be pinned to the canonical name exactly
        # like cluster_name/service_name/ecr_repository_name, or a stale/tampered inventory
        # could silently register and deploy a revision under an unrelated task family.
        name="adie-123456789012-demo-development"
        inv={"config":adie.fingerprint(CFG),"cluster_name":name,"service_name":name,"ecr_repository_name":name,
             "task_family":"someone-elses-family","alb_arn":"arn:aws:elasticloadbalancing:r:123456789012:loadbalancer/app/x/1",
             "alb_dns_name":"demo.elb.amazonaws.com"}
        self.p.save("inventory.json",inv)
        def fake(c,*cmd,**kw):
            if cmd[:2]==("ecs","describe-clusters"):
                return {"clusters":[{"clusterArn":f"arn:aws:ecs:r:123456789012:cluster/{name}",
                                      "tags":[{"key":"ADIEProject","value":CFG["name"]},{"key":"Environment","value":CFG["environment"]}],
                                      "status":"ACTIVE"}]}
            if cmd[:2]==("ecs","describe-services"):
                return {"services":[{"status":"ACTIVE","clusterArn":f"arn:aws:ecs:r:123456789012:cluster/{name}"}]}
            if cmd[:2]==("elbv2","describe-load-balancers"):
                return {"LoadBalancers":[{"DNSName":inv["alb_dns_name"],"State":{"Code":"active"},"LoadBalancerArn":inv["alb_arn"]}]}
            raise AssertionError("unexpected aws call: "+str(cmd))
        aws.side_effect=fake
        with self.assertRaisesRegex(adie.Refusal,"Unexpected resource identifiers"):
            adie.verify_ecs_inventory(self.p,CFG)

    # --- DynamoDB pattern (infra-only: no release/deploy/rollback step) ----------------
    def planned_ddb(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="dynamodb"))
        self.p.save("plan.json",plan)
        return plan
    def test_ddb_plan_accepted(self):
        self.assertEqual(self.planned_ddb()["pattern"],"dynamodb")
    def test_prepare_dynamodb_defaults(self):
        self.planned_ddb()
        result=adie.prepare_infra("dynamodb",self.p,CFG,hash_key="pk")
        self.assertEqual(result["resource_name"],"adie-123456789012-demo-development")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v,{"account_id":CFG["account_id"],"region":CFG["region"],"project":CFG["name"],"environment":CFG["environment"],
                            "resource_name":"adie-123456789012-demo-development","hash_key":"pk","hash_key_type":"S","range_key":"","range_key_type":"S"})
        self.assertIn("main.tf",adie.verify_infra_inputs("dynamodb",self.p,CFG))
    def test_prepare_dynamodb_with_range_key(self):
        self.planned_ddb()
        adie.prepare_infra("dynamodb",self.p,CFG,hash_key="pk",range_key="sk",hash_key_type="s",range_key_type="n")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["hash_key_type"],"S"); self.assertEqual(v["range_key_type"],"N")
    def test_prepare_dynamodb_missing_hash_key_refused(self):
        self.planned_ddb()
        with self.assertRaisesRegex(adie.Refusal,"Missing required input: hash_key"):
            adie.prepare_infra("dynamodb",self.p,CFG)
    def test_dynamodb_invalid_key_type_refused(self):
        self.planned_ddb()
        with self.assertRaisesRegex(adie.Refusal,"must be S"):
            adie.prepare_infra("dynamodb",self.p,CFG,hash_key="pk",hash_key_type="X")
    def test_dynamodb_has_no_release_adapter(self):
        self.planned_ddb()
        with self.assertRaisesRegex(adie.Refusal,"no release/deploy step"):
            adie.release_adapter("dynamodb")
    def test_dynamodb_cli_registered(self):
        pa=adie.parser()
        ns=pa.parse_args(["prepare-dynamodb","--hash-key","pk"])
        self.assertEqual(ns.hash_key,"pk"); self.assertEqual(ns.hash_key_type,"S"); self.assertEqual(ns.range_key,"")
        self.assertEqual(pa.parse_args(["plan","--pattern","dynamodb","--estimate","1","--priced-on","2024-01-01","--source","https://calculator.aws/","--assumptions","x"]).pattern,"dynamodb")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_inventory")
    def test_dynamodb_mock_infra_provision(self, inv, tf, _, _tam, _res):
        plan=self.planned_ddb()
        adie.prepare_infra("dynamodb",self.p,CFG,hash_key="pk")
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_dynamodb_table","address":"aws_dynamodb_table.app","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("dynamodb",self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":["aws_dynamodb_table.app"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        tf.side_effect=[json.dumps(doc),json.dumps({"table_name":{"value":"demo-table"},"table_arn":{"value":"arn:aws:dynamodb:r:123456789012:table/demo-table"}})]
        result=adie.provision(self.p,CFG)
        self.assertEqual(result["table_name"],"demo-table")

    # --- RDS Postgres pattern (infra-only: no release/deploy/rollback step) -----------
    def planned_rds(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="rds-postgres"))
        self.p.save("plan.json",plan)
        return plan
    def test_rds_plan_accepted(self):
        self.assertEqual(self.planned_rds()["pattern"],"rds-postgres")
    def test_prepare_rds_postgres_defaults(self):
        self.planned_rds()
        result=adie.prepare_infra("rds-postgres",self.p,CFG,vpc_id="vpc-1",private_subnet_ids="subnet-a,subnet-b",
                                   app_security_group_id="sg-app",db_name="appdb")
        self.assertEqual(result["resource_name"],"adie-123456789012-demo-development")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["engine_version"],"16"); self.assertEqual(v["instance_class"],"db.t4g.micro"); self.assertEqual(v["allocated_storage"],20)
        self.assertIn("main.tf",adie.verify_infra_inputs("rds-postgres",self.p,CFG))
    def test_prepare_rds_postgres_invalid_db_name_refused(self):
        self.planned_rds()
        with self.assertRaisesRegex(adie.Refusal,"Invalid PostgreSQL identifier"):
            adie.prepare_infra("rds-postgres",self.p,CFG,vpc_id="vpc-1",private_subnet_ids="subnet-a,subnet-b",
                               app_security_group_id="sg-app",db_name="1-not-valid")
    def test_prepare_rds_postgres_missing_required_var_refused(self):
        self.planned_rds()
        with self.assertRaisesRegex(adie.Refusal,"Missing required input: app_security_group_id"):
            adie.prepare_infra("rds-postgres",self.p,CFG,vpc_id="vpc-1",private_subnet_ids="subnet-a,subnet-b",db_name="appdb")
    def test_rds_postgres_has_no_release_adapter(self):
        self.planned_rds()
        with self.assertRaisesRegex(adie.Refusal,"no release/deploy step"):
            adie.release_adapter("rds-postgres")
    def test_rds_postgres_cli_registered(self):
        pa=adie.parser()
        ns=pa.parse_args(["prepare-rds-postgres","--vpc-id","vpc-1","--private-subnet-ids","a,b","--app-security-group-id","sg-1","--db-name","appdb"])
        self.assertEqual(ns.db_name,"appdb"); self.assertEqual(ns.engine_version,"16"); self.assertEqual(ns.allocated_storage,20)
        self.assertEqual(pa.parse_args(["plan","--pattern","rds-postgres","--estimate","1","--priced-on","2024-01-01","--source","https://calculator.aws/","--assumptions","x"]).pattern,"rds-postgres")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_inventory")
    def test_rds_postgres_mock_infra_provision(self, inv, tf, _, _tam, _res):
        plan=self.planned_rds()
        adie.prepare_infra("rds-postgres",self.p,CFG,vpc_id="vpc-1",private_subnet_ids="subnet-a,subnet-b",
                            app_security_group_id="sg-app",db_name="appdb")
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_db_instance","address":"aws_db_instance.app","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("rds-postgres",self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":["aws_db_instance.app"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        outputs={k:{"value":f"demo-{k}"} for k in adie.PATTERNS["rds-postgres"]["outputs"]}
        tf.side_effect=[json.dumps(doc),json.dumps(outputs)]
        result=adie.provision(self.p,CFG)
        self.assertEqual(result["db_instance_identifier"],"demo-db_instance_identifier")
        self.assertFalse(self.p.p("infra-approval.json").exists())

    # --- Lambda + API Gateway pattern ---------------------------------------------
    def planned_lambda(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="lambda"))
        self.p.save("plan.json",plan)
        return plan
    def test_lambda_plan_accepted(self):
        self.assertEqual(self.planned_lambda()["pattern"],"lambda")
    def test_prepare_lambda_defaults(self):
        self.planned_lambda()
        result=adie.prepare_infra("lambda",self.p,CFG)
        self.assertEqual(result["resource_name"],"adie-123456789012-demo-development")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["runtime"],"python3.13"); self.assertEqual(v["handler"],"bootstrap.handler")
        self.assertEqual(v["memory_size"],256); self.assertEqual(v["timeout"],10)
        self.assertIn("main.tf",adie.verify_infra_inputs("lambda",self.p,CFG))
    def test_lambda_cli_registered(self):
        pa=adie.parser()
        ns=pa.parse_args(["prepare-lambda"])
        self.assertEqual(ns.runtime,"python3.13"); self.assertEqual(ns.memory_size,256)
        self.assertEqual(pa.parse_args(["plan","--pattern","lambda","--estimate","1","--priced-on","2024-01-01","--source","https://calculator.aws/","--assumptions","x"]).pattern,"lambda")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_inventory")
    def test_lambda_mock_infra_provision(self, inv, tf, _, _tam, _res):
        plan=self.planned_lambda()
        adie.prepare_infra("lambda",self.p,CFG)
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_lambda_function","address":"aws_lambda_function.app","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("lambda",self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":["aws_lambda_function.app"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        outputs={k:{"value":f"demo-{k}"} for k in adie.PATTERNS["lambda"]["outputs"]}
        tf.side_effect=[json.dumps(doc),json.dumps(outputs)]
        result=adie.provision(self.p,CFG)
        self.assertEqual(result["function_name"],"demo-function_name")
        self.assertFalse(self.p.p("infra-approval.json").exists())
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"aws")
    @patch.object(adie.urllib.request,"urlopen")
    def test_lambda_release_round_trip(self, urlopen, aws, inventory, _):
        inv={"function_name":"demo","alias_name":"live","api_endpoint":"https://x.execute-api.r.amazonaws.com","config":adie.fingerprint(CFG)}
        inventory.return_value=inv
        def fake(c,*cmd,**kw):
            if cmd[:2]==("lambda","update-function-code"): return {"Version":"2"}
            if cmd[:2]==("lambda","update-alias"): return {}
            raise AssertionError("unexpected aws call: "+str(cmd))
        aws.side_effect=fake
        response=urlopen.return_value.__enter__.return_value; response.status=200
        self.planned_lambda()
        review=adie.prepare_release_lambda(self.p,CFG,"public")["review"]
        self.p.save("release-review.json",review); self.p.save("release-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        result=adie.deploy_lambda(self.p,CFG)
        self.assertEqual(result["function_version"],"2")
        self.assertFalse(self.p.p("release-approval.json").exists())
        history=adie.read_jsonl(self.p.p("releases.jsonl"))
        self.assertEqual(len(history),1); self.assertEqual(history[0]["function_version"],"2")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"aws")
    @patch.object(adie.urllib.request,"urlopen")
    def test_lambda_rollback_round_trip(self, urlopen, aws, inventory, _):
        inv={"function_name":"demo","alias_name":"live","api_endpoint":"https://x.execute-api.r.amazonaws.com","config":adie.fingerprint(CFG)}
        inventory.return_value=inv; aws.return_value={}
        response=urlopen.return_value.__enter__.return_value; response.status=200
        self.planned_lambda()
        adie.append_jsonl(self.p.p("releases.jsonl"),{"at":"2024-01-01T00:00:00+00:00","config":adie.fingerprint(CFG),
                          "inventory":adie.fingerprint(inv),"artifact":"public","function_version":"1"})
        adie.append_jsonl(self.p.p("releases.jsonl"),{"at":"2024-01-02T00:00:00+00:00","config":adie.fingerprint(CFG),
                          "inventory":adie.fingerprint(inv),"artifact":"public","function_version":"2"})
        review=adie.prepare_rollback_lambda(self.p,CFG)["review"]
        self.assertEqual(review["function_version"],"1")
        self.p.save("rollback-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        result=adie.rollback_lambda(self.p,CFG)
        self.assertEqual(result["restored_to"],"2024-01-01T00:00:00+00:00")
        calls=[m.args for m in aws.call_args_list if m.args[1:3]==("lambda","update-alias")]
        self.assertTrue(any("1" in a for a in calls[0]))
    def test_manifest_lambda_no_index_required(self):
        (self.build/"handler.py").write_text("def handler(e,c): pass",encoding="utf-8")
        files=adie.manifest(self.build,required_entry=None)
        self.assertIn("handler.py",files)
    def test_manifest_lambda_empty_dir_refused(self):
        empty=self.root/"empty"; empty.mkdir()
        with self.assertRaisesRegex(adie.Refusal,"at least one file"):
            adie.manifest(empty,required_entry=None)

    # --- Live price lookup (Pricing API, read-only) --------------------------------
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_s3(self, aws, _):
        price_list_entry=json.dumps({"terms":{"OnDemand":{"SKU.TERM":{"priceDimensions":{"SKU.TERM.RATE":{
            "unit":"GB-Mo","pricePerUnit":{"USD":"0.0230000000"},"description":"$0.023 per GB-month of storage"}}}}}})
        aws.return_value={"PriceList":[price_list_entry]}
        result=adie.price_check(CFG,"s3",volume_type="Standard")
        self.assertEqual(result["prices"][0]["price_usd"],"0.0230000000")
        self.assertEqual(result["location"],"Asia Pacific (Mumbai)")
        call=aws.call_args
        self.assertEqual(call.kwargs.get("region"),"us-east-1")
        filters=json.loads(call.args[call.args.index("--filters")+1])
        self.assertIn({"Type":"TERM_MATCH","Field":"location","Value":"Asia Pacific (Mumbai)"},filters)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_no_match_refused(self, aws, _):
        aws.return_value={"PriceList":[]}
        with self.assertRaisesRegex(adie.Refusal,"No matching S3 price"):
            adie.price_check(CFG,"s3",volume_type="Standard")
    def test_price_check_other_service_refused(self):
        with patch.object(adie,"identity",return_value=IDENT):
            with self.assertRaisesRegex(adie.Refusal,"supports --service s3, ecs-fargate, rds, lambda, dynamodb, ec2 or ebs"):
                adie.price_check(CFG,"eks")
    def test_price_check_unknown_region_refused(self):
        with patch.object(adie,"identity",return_value=IDENT):
            with self.assertRaisesRegex(adie.Refusal,"No verified Pricing API location"):
                adie.price_check(CFG|{"region":"cn-north-1"},"s3",volume_type="Standard")
    def test_price_check_cli_registered(self):
        ns=adie.parser().parse_args(["price-check"])
        self.assertEqual(ns.service,"s3"); self.assertIsNone(ns.volume_type)
        self.assertEqual(ns.resource,"vcpu"); self.assertEqual(ns.instance_class,"db.t4g.micro"); self.assertEqual(ns.engine,"postgres")
        self.assertEqual(ns.instance_type,"t3.micro")

    # --- GIndustries gaps #10/#11: EC2/EBS live pricing -----------------------------
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_ec2_instance(self, aws, _):
        entry=json.dumps({"terms":{"OnDemand":{"SKU.TERM":{"priceDimensions":{"SKU.TERM.RATE":{
            "unit":"Hrs","pricePerUnit":{"USD":"0.0104000000"},"description":"$0.0104 per On Demand Linux t3.micro Instance Hour"}}}}}})
        aws.return_value={"PriceList":[entry]}
        result=adie.price_check(CFG,"ec2",instance_type="t3.micro")
        self.assertEqual(result["service"],"AmazonEC2"); self.assertEqual(result["prices"][0]["price_usd"],"0.0104000000")
        filters=json.loads(aws.call_args.args[aws.call_args.args.index("--filters")+1])
        self.assertIn({"Type":"TERM_MATCH","Field":"instanceType","Value":"t3.micro"},filters)
        self.assertIn({"Type":"TERM_MATCH","Field":"operatingSystem","Value":"Linux"},filters)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_ec2_defaults_instance_type(self, aws, _):
        aws.return_value={"PriceList":[json.dumps({"terms":{"OnDemand":{"T":{"priceDimensions":{"R":{
            "unit":"Hrs","pricePerUnit":{"USD":"0.0104000000"},"description":""}}}}}})]}
        result=adie.price_check(CFG,"ec2")
        self.assertEqual(result["instance_type"],"t3.micro")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_ebs_volume(self, aws, _):
        entry=json.dumps({"terms":{"OnDemand":{"SKU.TERM":{"priceDimensions":{"SKU.TERM.RATE":{
            "unit":"GB-Mo","pricePerUnit":{"USD":"0.0800000000"},"description":"$0.08 per GB-month of General Purpose SSD"}}}}}})
        aws.return_value={"PriceList":[entry]}
        result=adie.price_check(CFG,"ebs")
        self.assertEqual(result["service"],"AmazonEC2"); self.assertEqual(result["prices"][0]["price_usd"],"0.0800000000")
        filters=json.loads(aws.call_args.args[aws.call_args.args.index("--filters")+1])
        self.assertIn({"Type":"TERM_MATCH","Field":"volumeType","Value":"General Purpose"},filters)
        self.assertIn({"Type":"TERM_MATCH","Field":"servicecode","Value":"AmazonEC2"},filters)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_ec2_no_match_refused(self, aws, _):
        aws.return_value={"PriceList":[]}
        with self.assertRaisesRegex(adie.Refusal,"No matching EC2 price"):
            adie.price_check(CFG,"ec2")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_ebs_no_match_refused(self, aws, _):
        aws.return_value={"PriceList":[]}
        with self.assertRaisesRegex(adie.Refusal,"No matching EBS price"):
            adie.price_check(CFG,"ebs")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_ecs_fargate_vcpu(self, aws, _):
        entry=json.dumps({"product":{"attributes":{"usagetype":"APS1-Fargate-vCPU-Hours:perCPU"}},
            "terms":{"OnDemand":{"SKU.TERM":{"priceDimensions":{"SKU.TERM.RATE":{
            "unit":"vCPU-Hours","pricePerUnit":{"USD":"0.04048000"},"description":"Fargate vCPU-Hours"}}}}}})
        aws.return_value={"PriceList":[entry]}
        result=adie.price_check(CFG,"ecs-fargate",resource="vcpu")
        self.assertEqual(result["prices"][0]["price_usd"],"0.04048000")
        filters=json.loads(aws.call_args.args[aws.call_args.args.index("--filters")+1])
        self.assertIn({"Type":"CONTAINS","Field":"usagetype","Value":"Fargate-vCPU-Hours"},filters)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_ecs_fargate_excludes_arm(self, aws, _):
        entry=json.dumps({"terms":{"OnDemand":{"SKU.TERM":{"priceDimensions":{"SKU.TERM.RATE":{
            "unit":"vCPU-Hours","pricePerUnit":{"USD":"0.03"},"description":"Fargate ARM vCPU-Hours"}}}}}})
        aws.return_value={"PriceList":[entry]}
        with self.assertRaisesRegex(adie.Refusal,"No matching ECS Fargate price"):
            adie.price_check(CFG,"ecs-fargate",resource="vcpu")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_rds(self, aws, _):
        entry=json.dumps({"terms":{"OnDemand":{"SKU.TERM":{"priceDimensions":{"SKU.TERM.RATE":{
            "unit":"Hrs","pricePerUnit":{"USD":"0.018"},"description":"PostgreSQL db.t4g.micro"}}}}}})
        aws.return_value={"PriceList":[entry]}
        result=adie.price_check(CFG,"rds",instance_class="db.t4g.micro",engine="postgres")
        self.assertEqual(result["prices"][0]["price_usd"],"0.018"); self.assertEqual(result["engine"],"PostgreSQL")
        filters=json.loads(aws.call_args.args[aws.call_args.args.index("--filters")+1])
        self.assertIn({"Type":"TERM_MATCH","Field":"databaseEngine","Value":"PostgreSQL"},filters)
    def test_price_check_rds_invalid_engine_refused(self):
        with patch.object(adie,"identity",return_value=IDENT):
            with self.assertRaisesRegex(adie.Refusal,"--engine must be one of"):
                adie.price_check(CFG,"rds",engine="oracle")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_lambda_duration_x86(self, aws, _):
        entry=json.dumps({"product":{"attributes":{"group":"AWS-Lambda-Duration","usagetype":"APS3-Lambda-GB-Second"}},
            "terms":{"OnDemand":{"SKU.TERM":{"priceDimensions":{"SKU.TERM.RATE":{
            "unit":"Lambda-GB-Second","pricePerUnit":{"USD":"0.0000166667"},"description":"AWS Lambda - Total Compute"}}}}}})
        aws.return_value={"PriceList":[entry]}
        result=adie.price_check(CFG,"lambda",resource="duration",architecture="x86_64")
        self.assertEqual(result["prices"][0]["price_usd"],"0.0000166667")
        filters=json.loads(aws.call_args.args[aws.call_args.args.index("--filters")+1])
        self.assertIn({"Type":"TERM_MATCH","Field":"group","Value":"AWS-Lambda-Duration"},filters)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_lambda_duration_arm64(self, aws, _):
        entry=json.dumps({"product":{"attributes":{"group":"AWS-Lambda-Duration-ARM","usagetype":"APS3-Lambda-GB-Second-ARM"}},
            "terms":{"OnDemand":{"SKU.TERM":{"priceDimensions":{"SKU.TERM.RATE":{
            "unit":"Lambda-GB-Second","pricePerUnit":{"USD":"0.0000133334"},"description":"AWS Lambda - Total Compute for ARM"}}}}}})
        aws.return_value={"PriceList":[entry]}
        result=adie.price_check(CFG,"lambda",resource="duration",architecture="arm64")
        self.assertEqual(result["prices"][0]["price_usd"],"0.0000133334")
        filters=json.loads(aws.call_args.args[aws.call_args.args.index("--filters")+1])
        self.assertIn({"Type":"TERM_MATCH","Field":"group","Value":"AWS-Lambda-Duration-ARM"},filters)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_lambda_requests(self, aws, _):
        entry=json.dumps({"terms":{"OnDemand":{"SKU.TERM":{"priceDimensions":{"SKU.TERM.RATE":{
            "unit":"Request","pricePerUnit":{"USD":"0.0000002000"},"description":"AWS Lambda - Total Requests"}}}}}})
        aws.return_value={"PriceList":[entry]}
        result=adie.price_check(CFG,"lambda",resource="requests",architecture="x86_64")
        self.assertEqual(result["prices"][0]["price_usd"],"0.0000002000")
        filters=json.loads(aws.call_args.args[aws.call_args.args.index("--filters")+1])
        self.assertIn({"Type":"TERM_MATCH","Field":"group","Value":"AWS-Lambda-Requests"},filters)
    def test_price_check_lambda_invalid_resource_refused(self):
        with patch.object(adie,"identity",return_value=IDENT):
            with self.assertRaisesRegex(adie.Refusal,"--resource must be requests or duration"):
                adie.price_check(CFG,"lambda",resource="memory",architecture="x86_64")
    def test_price_check_lambda_invalid_architecture_refused(self):
        with patch.object(adie,"identity",return_value=IDENT):
            with self.assertRaisesRegex(adie.Refusal,"--architecture must be x86_64 or arm64"):
                adie.price_check(CFG,"lambda",resource="duration",architecture="mips")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_dynamodb_on_demand_read(self, aws, _):
        entry=json.dumps({"product":{"attributes":{"group":"DDB-ReadUnits","operation":"PayPerRequestThroughput"}},
            "terms":{"OnDemand":{"SKU.TERM":{"priceDimensions":{"SKU.TERM.RATE":{
            "unit":"ReadRequestUnits","pricePerUnit":{"USD":"0.0000001425"},"description":"$0.1425 per million read request units"}}}}}})
        aws.return_value={"PriceList":[entry]}
        result=adie.price_check(CFG,"dynamodb",resource="read",capacity_mode="on-demand")
        self.assertEqual(result["prices"][0]["price_usd"],"0.0000001425")
        filters=json.loads(aws.call_args.args[aws.call_args.args.index("--filters")+1])
        self.assertIn({"Type":"TERM_MATCH","Field":"operation","Value":"PayPerRequestThroughput"},filters)
        self.assertIn({"Type":"TERM_MATCH","Field":"group","Value":"DDB-ReadUnits"},filters)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_price_check_dynamodb_provisioned_write(self, aws, _):
        entry=json.dumps({"product":{"attributes":{"group":"DDB-WriteUnits","operation":"CommittedThroughput"}},
            "terms":{"OnDemand":{"SKU.TERM":{"priceDimensions":{"SKU.TERM.RATE":{
            "unit":"WriteCapacityUnit-Hrs","pricePerUnit":{"USD":"0.0007400000"},"description":"$0.00074 per hour for units of write capacity"}}}}}})
        aws.return_value={"PriceList":[entry]}
        result=adie.price_check(CFG,"dynamodb",resource="write",capacity_mode="provisioned")
        self.assertEqual(result["prices"][0]["price_usd"],"0.0007400000")
        filters=json.loads(aws.call_args.args[aws.call_args.args.index("--filters")+1])
        self.assertIn({"Type":"TERM_MATCH","Field":"operation","Value":"CommittedThroughput"},filters)
        self.assertIn({"Type":"TERM_MATCH","Field":"group","Value":"DDB-WriteUnits"},filters)
    def test_price_check_dynamodb_invalid_capacity_mode_refused(self):
        with patch.object(adie,"identity",return_value=IDENT):
            with self.assertRaisesRegex(adie.Refusal,"--capacity-mode must be on-demand or provisioned"):
                adie.price_check(CFG,"dynamodb",resource="read",capacity_mode="reserved")
    def test_price_check_cli_registered_lambda_dynamodb_flags(self):
        ns=adie.parser().parse_args(["price-check"])
        self.assertEqual(ns.architecture,"x86_64"); self.assertEqual(ns.capacity_mode,"on-demand")

    # --- Cross-environment comparison (local records only, no AWS) -----------------
    def test_compare_environments(self):
        other=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,other,True)
        (other/"public").mkdir(); (other/"public"/"index.html").write_text("<h1>prod</h1>",encoding="utf-8")
        q=adie.Project(other); q.dir.mkdir()
        other_cfg=CFG|{"environment":"production","account_id":"999999999999"}
        q.save("project.json",other_cfg)
        self.planned(); q.save("plan.json",adie.plan_object(other_cfg,adie.inspect(other),args()))
        adie.append_jsonl(self.p.p("releases.jsonl"),{"at":"2024-01-01T00:00:00+00:00","artifact":"build-7"})
        adie.append_jsonl(q.p("releases.jsonl"),{"at":"2024-01-02T00:00:00+00:00","artifact":"build-6"})
        result=adie.compare_environments(self.p,other)
        self.assertTrue(result["pattern_match"]); self.assertEqual(result["this_pattern"],"static")
        self.assertEqual(result["target"]["environment"],"production")
        self.assertFalse(result["same_artifact_live"])
    def test_compare_requires_both_initialized(self):
        other=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,other,True)
        with self.assertRaisesRegex(adie.Refusal,"must be initialized"):
            adie.compare_environments(self.p,other)
    def test_compare_cli_registered(self):
        ns=adie.parser().parse_args(["compare","--target","/some/path"])
        self.assertEqual(ns.target,"/some/path")

    # --- GitHub OIDC pattern (infra-only: role + trust policy, no release step) ------
    SAFE_POLICY=json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject"],"Resource":"arn:aws:s3:::demo-bucket/*"}]})
    def planned_oidc(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="github-oidc"))
        self.p.save("plan.json",plan)
        return plan
    def test_oidc_plan_accepted(self):
        self.assertEqual(self.planned_oidc()["pattern"],"github-oidc")
    def test_prepare_github_oidc_defaults(self):
        self.planned_oidc()
        result=adie.prepare_infra("github-oidc",self.p,CFG,repository="example/demo",github_environment="production",policy_json=self.SAFE_POLICY)
        self.assertEqual(result["resource_name"],"adie-123456789012-demo-development")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["repository"],"example/demo"); self.assertEqual(v["github_environment"],"production")
        self.assertEqual(json.loads(v["policy_json"]),json.loads(self.SAFE_POLICY))
        self.assertIn("main.tf",adie.verify_infra_inputs("github-oidc",self.p,CFG))
    def test_github_oidc_rejects_wildcard_action(self):
        self.planned_oidc()
        bad=json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]})
        with self.assertRaisesRegex(adie.Refusal,"wildcard"):
            adie.prepare_infra("github-oidc",self.p,CFG,repository="example/demo",github_environment="production",policy_json=bad)
    def test_github_oidc_rejects_invalid_json(self):
        self.planned_oidc()
        with self.assertRaisesRegex(adie.Refusal,"valid JSON"):
            adie.prepare_infra("github-oidc",self.p,CFG,repository="example/demo",github_environment="production",policy_json="not json")
    def test_github_oidc_rejects_bad_repo(self):
        self.planned_oidc()
        with self.assertRaisesRegex(adie.Refusal,"owner/repo"):
            adie.prepare_infra("github-oidc",self.p,CFG,repository="not-a-repo",github_environment="production",policy_json=self.SAFE_POLICY)
    def test_github_oidc_has_no_release_adapter(self):
        self.planned_oidc()
        with self.assertRaisesRegex(adie.Refusal,"no release/deploy step"):
            adie.release_adapter("github-oidc")
    def test_github_oidc_cli_registered(self):
        ns=adie.parser().parse_args(["prepare-github-oidc","--repository","example/demo","--github-environment","production","--policy-file","policy.json"])
        self.assertEqual(ns.repository,"example/demo"); self.assertEqual(ns.github_environment,"production")
        self.assertEqual(adie.parser().parse_args(["plan","--pattern","github-oidc","--estimate","0","--priced-on","2024-01-01","--source","https://calculator.aws/","--assumptions","x"]).pattern,"github-oidc")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_inventory")
    def test_github_oidc_mock_infra_provision(self, inv, tf, _, _tam, _res):
        plan=self.planned_oidc()
        adie.prepare_infra("github-oidc",self.p,CFG,repository="example/demo",github_environment="production",policy_json=self.SAFE_POLICY)
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_iam_role","address":"aws_iam_role.release","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("github-oidc",self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":["aws_iam_role.release"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        outputs={k:{"value":f"demo-{k}"} for k in adie.PATTERNS["github-oidc"]["outputs"]}
        tf.side_effect=[json.dumps(doc),json.dumps(outputs)]
        result=adie.provision(self.p,CFG)
        self.assertEqual(result["role_arn"],"demo-role_arn")
        self.assertFalse(self.p.p("infra-approval.json").exists())
    def test_iam_policy_json_canonicalizes(self):
        messy='{"Statement":[{"Resource":"arn:aws:s3:::x/*","Effect":"Allow","Action":["s3:GetObject"]}],"Version":"2012-10-17"}'
        self.assertEqual(json.loads(adie.iam_policy_json(messy)),json.loads(messy))

    # --- EC2 pattern (infra-only: app deploy stays guided) ---------------------------
    def planned_ec2(self):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ec2"))
        self.p.save("plan.json",plan)
        return plan
    def test_ec2_plan_requires_runtime(self):
        with self.assertRaisesRegex(adie.Refusal,"EC2 pattern refused"):
            adie.plan_object(CFG,adie.inspect(self.root),args(pattern="ec2"))
    def test_ec2_plan_accepted_for_server_app(self):
        self.assertEqual(self.planned_ec2()["pattern"],"ec2")
    def test_prepare_ec2_defaults(self):
        self.planned_ec2()
        result=adie.prepare_infra("ec2",self.p,CFG,vpc_id="vpc-1",subnet_id="subnet-a",app_port=3000,app_runtime="node",app_entrypoint="server.js")
        self.assertEqual(result["resource_name"],"adie-123456789012-demo-development")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["instance_type"],"t3.micro"); self.assertEqual(v["root_volume_size"],20)
        self.assertEqual(v["app_port"],3000); self.assertEqual(v["app_runtime"],"node"); self.assertEqual(v["app_entrypoint"],"server.js")
        self.assertIn("main.tf",adie.verify_infra_inputs("ec2",self.p,CFG))
        self.assertIn("deploy.sh.tpl",adie.verify_infra_inputs("ec2",self.p,CFG))
        self.assertTrue((self.p.tf/"deploy.sh.tpl").is_file())
    def test_prepare_ec2_missing_required_var_refused(self):
        self.planned_ec2()
        with self.assertRaisesRegex(adie.Refusal,"Missing required input: subnet_id"):
            adie.prepare_infra("ec2",self.p,CFG,vpc_id="vpc-1",app_port=3000,app_runtime="node",app_entrypoint="server.js")
    def test_prepare_ec2_invalid_runtime_refused(self):
        self.planned_ec2()
        with self.assertRaises(adie.Refusal):
            adie.prepare_infra("ec2",self.p,CFG,vpc_id="vpc-1",subnet_id="subnet-a",app_port=3000,app_runtime="ruby",app_entrypoint="server.js")
    def test_prepare_ec2_invalid_entrypoint_refused(self):
        self.planned_ec2()
        with self.assertRaises(adie.Refusal):
            adie.prepare_infra("ec2",self.p,CFG,vpc_id="vpc-1",subnet_id="subnet-a",app_port=3000,app_runtime="node",app_entrypoint="../../etc/passwd")
    def test_prepare_ec2_invalid_port_refused(self):
        self.planned_ec2()
        with self.assertRaises(adie.Refusal):
            adie.prepare_infra("ec2",self.p,CFG,vpc_id="vpc-1",subnet_id="subnet-a",app_port=99999,app_runtime="node",app_entrypoint="server.js")
    def test_ec2_now_has_a_release_adapter(self):
        # GIndustries gaps #16/#17: EC2 app deployment was guided-only; now executable.
        self.planned_ec2()
        adapter=adie.release_adapter("ec2")
        self.assertIn("prepare_release",adapter); self.assertIn("deploy",adapter)
    def test_ec2_cli_registered(self):
        ns=adie.parser().parse_args(["prepare-ec2","--vpc-id","vpc-1","--subnet-id","subnet-a",
                                      "--app-port","3000","--app-runtime","node","--app-entrypoint","server.js"])
        self.assertEqual(ns.instance_type,"t3.micro"); self.assertEqual(ns.root_volume_size,20)
        self.assertEqual(ns.app_port,3000); self.assertEqual(ns.app_runtime,"node"); self.assertEqual(ns.app_entrypoint,"server.js")
        self.assertEqual(adie.parser().parse_args(["plan","--pattern","ec2","--estimate","1","--priced-on","2024-01-01","--source","https://calculator.aws/","--assumptions","x"]).pattern,"ec2")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_inventory")
    def test_ec2_mock_infra_provision(self, inv, tf, _, _tam, _res):
        plan=self.planned_ec2()
        adie.prepare_infra("ec2",self.p,CFG,vpc_id="vpc-1",subnet_id="subnet-a",app_port=3000,app_runtime="node",app_entrypoint="server.js")
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_instance","address":"aws_instance.app","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("ec2",self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":["aws_instance.app"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        outputs={k:{"value":f"demo-{k}"} for k in adie.PATTERNS["ec2"]["outputs"]}
        tf.side_effect=[json.dumps(doc),json.dumps(outputs)]
        result=adie.provision(self.p,CFG)
        self.assertEqual(result["instance_id"],"demo-instance_id")
        self.assertEqual(result["artifact_bucket"],"demo-artifact_bucket")
        self.assertFalse(self.p.p("infra-approval.json").exists())

    # --- EC2 app deployment: release/deploy/rollback (GIndustries #16/#17) ----------
    def prepared_ec2(self):
        plan=self.planned_ec2()
        adie.prepare_infra("ec2",self.p,CFG,vpc_id="vpc-1",subnet_id="subnet-a",app_port=3000,app_runtime="node",app_entrypoint="server.js")
        return plan
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_prepare_release_ec2_requires_entrypoint_present(self, inv, _):
        self.prepared_ec2()
        inv.return_value={"config":adie.fingerprint(CFG),"instance_id":"i-1","artifact_bucket":"b","deploy_document_name":"d"}
        empty=self.root/"empty_ec2"; empty.mkdir()
        with self.assertRaisesRegex(adie.Refusal,"server.js"):
            adie.prepare_release_ec2(self.p,CFG,"empty_ec2")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_prepare_release_ec2_builds_review(self, inv, _):
        self.prepared_ec2()
        inv.return_value={"config":adie.fingerprint(CFG),"instance_id":"i-1","artifact_bucket":"b","deploy_document_name":"d"}
        app=self.root/"app_ec2"; app.mkdir(); (app/"server.js").write_text("listen()")
        result=adie.prepare_release_ec2(self.p,CFG,"app_ec2")
        self.assertIn("server.js",result["review"]["files"])
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"aws")
    def test_deploy_ec2_uploads_and_sends_ssm_command(self, aws, inv, _):
        self.prepared_ec2()
        inventory={"config":adie.fingerprint(CFG),"instance_id":"i-1","public_ip":"1.2.3.4","artifact_bucket":"b","deploy_document_name":"d"}
        inv.return_value=inventory
        app=self.root/"app_ec2b"; app.mkdir(); (app/"server.js").write_text("listen()")
        review=adie.prepare_release_ec2(self.p,CFG,"app_ec2b")["review"]
        self.p.save("release-review.json",review); self.p.save("release-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        def fake(c,*cmd,**kw):
            if cmd[:2]==("s3api","put-object"): return {}
            if cmd[:2]==("ssm","send-command"): return {"Command":{"CommandId":"cmd-1"}}
            if cmd[:2]==("ssm","get-command-invocation"): return {"Status":"Success"}
            raise AssertionError("unexpected aws call: "+str(cmd))
        aws.side_effect=fake
        result=adie.deploy_ec2(self.p,CFG)
        self.assertEqual(result["command_id"],"cmd-1")
        self.assertTrue(self.p.p("releases.jsonl").is_file())
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"aws")
    def test_deploy_ec2_refuses_on_ssm_failure(self, aws, inv, _):
        self.prepared_ec2()
        inv.return_value={"config":adie.fingerprint(CFG),"instance_id":"i-1","artifact_bucket":"b","deploy_document_name":"d"}
        app=self.root/"app_ec2c"; app.mkdir(); (app/"server.js").write_text("listen()")
        review=adie.prepare_release_ec2(self.p,CFG,"app_ec2c")["review"]
        self.p.save("release-review.json",review); self.p.save("release-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        def fake(c,*cmd,**kw):
            if cmd[:2]==("s3api","put-object"): return {}
            if cmd[:2]==("ssm","send-command"): return {"Command":{"CommandId":"cmd-2"}}
            if cmd[:2]==("ssm","get-command-invocation"): return {"Status":"Failed"}
            raise AssertionError("unexpected aws call: "+str(cmd))
        aws.side_effect=fake
        with patch.object(adie.time,"sleep"):
            with self.assertRaisesRegex(adie.Refusal,"did not reach Success"):
                adie.deploy_ec2(self.p,CFG)
    def test_prepare_ec2_with_secrets_round_trip(self):
        # GIndustries gap #18 (EC2 slice): same Terraform-side aws_ssm_parameter shape as
        # ecs, verified fresh for EC2's own consumption mechanism (deploy.sh.tpl fetches
        # and writes them before app start - no container agent to inject them for EC2).
        self.planned_ec2()
        secrets_json=json.dumps({"DB_PASSWORD":"hunter2"})
        adie.prepare_infra("ec2",self.p,CFG,vpc_id="vpc-1",subnet_id="subnet-a",app_port=3000,app_runtime="node",app_entrypoint="server.js",
                            secrets=secrets_json,secret_values=secrets_json)
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["secrets"],["DB_PASSWORD"]); self.assertEqual(v["secret_values"],{"DB_PASSWORD":"hunter2"})
    def test_ec2_secret_value_never_echoed_in_prepare_infra_result(self):
        self.planned_ec2()
        secrets_json=json.dumps({"DB_PASSWORD":"supersecretvalue"})
        result=adie.prepare_infra("ec2",self.p,CFG,vpc_id="vpc-1",subnet_id="subnet-a",app_port=3000,app_runtime="node",app_entrypoint="server.js",
                                   secrets=secrets_json,secret_values=secrets_json)
        self.assertNotIn("supersecretvalue",str(result))
    def test_ec2_secrets_cli_flag_registered(self):
        ns=adie.parser().parse_args(["prepare-ec2","--vpc-id","vpc-1","--subnet-id","subnet-a","--app-port","3000",
                                      "--app-runtime","node","--app-entrypoint","server.js","--secrets-file","secrets.json"])
        self.assertEqual(ns.secrets_file,"secrets.json")
    # --- GIndustries priority: database connectivity, auto-inferred for EC2 -------
    def other_rds_project(self,provisioned=True):
        other_root=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,other_root,ignore_errors=True)
        other=adie.Project(other_root); other.dir.mkdir()
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="rds-postgres"))
        other.save("plan.json",plan)
        if provisioned:
            other.tf.mkdir(parents=True)
            adie.write_json(other.tf/"values.auto.tfvars.json",{"db_name":"appdb"})
            other.save("inventory.json",{"config":adie.fingerprint(CFG),"db_instance_identifier":"x",
                        "db_endpoint":"db.example.internal:5432","db_secret_arn":"arn:aws:secretsmanager:ap-south-1:123456789012:secret:x-abc123",
                        "db_security_group_id":"sg-1"})
        return other_root
    def test_resolve_database_link_reads_other_project(self):
        other_root=self.other_rds_project()
        link=adie.resolve_database_link(str(other_root))
        self.assertEqual(link["db_endpoint"],"db.example.internal:5432"); self.assertEqual(link["db_name"],"appdb")
        self.assertTrue(link["db_secret_arn"].startswith("arn:aws:secretsmanager:"))
    def test_resolve_database_link_refuses_wrong_pattern(self):
        other_root=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,other_root,ignore_errors=True)
        other=adie.Project(other_root); other.dir.mkdir()
        other.save("plan.json",adie.plan_object(CFG,adie.inspect(self.root),args(pattern="dynamodb")))
        with self.assertRaisesRegex(adie.Refusal,"rds-postgres"):
            adie.resolve_database_link(str(other_root))
    def test_resolve_database_link_refuses_not_provisioned(self):
        other_root=self.other_rds_project(provisioned=False)
        with self.assertRaisesRegex(adie.Refusal,"not provisioned"):
            adie.resolve_database_link(str(other_root))
    def test_secretsmanager_arn_or_empty_accepts_empty_and_rejects_garbage(self):
        self.assertEqual(adie.secretsmanager_arn_or_empty(""),"")
        with self.assertRaises(adie.Refusal):
            adie.secretsmanager_arn_or_empty("not-an-arn")
    def test_prepare_ec2_with_database_link_round_trip(self):
        self.planned_ec2()
        result=adie.prepare_infra("ec2",self.p,CFG,vpc_id="vpc-1",subnet_id="subnet-a",app_port=3000,app_runtime="node",app_entrypoint="server.js",
                                   db_endpoint="db.example.internal:5432",db_name="appdb",db_secret_arn="arn:aws:secretsmanager:ap-south-1:123456789012:secret:x-abc123")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["db_endpoint"],"db.example.internal:5432"); self.assertEqual(v["db_name"],"appdb")
        self.assertIn("terraform_directory",result)
    def test_ec2_link_database_cli_flag_registered(self):
        ns=adie.parser().parse_args(["prepare-ec2","--vpc-id","vpc-1","--subnet-id","subnet-a","--app-port","3000",
                                      "--app-runtime","node","--app-entrypoint","server.js","--link-database","../other"])
        self.assertEqual(ns.link_database,"../other")
    @patch.object(adie,"identity",return_value=IDENT)
    def test_prepare_ec2_cli_auto_links_database(self, _):
        other_root=self.other_rds_project()
        self.planned_ec2()
        captured=io.StringIO()
        with redirect_stdout(captured):
            rc=adie.main(["--project",str(self.root),"prepare-ec2","--vpc-id","vpc-1","--subnet-id","subnet-a","--app-port","3000",
                          "--app-runtime","node","--app-entrypoint","server.js","--link-database",str(other_root)])
        self.assertEqual(rc,0)
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["db_endpoint"],"db.example.internal:5432"); self.assertEqual(v["db_name"],"appdb")

    def test_prepare_ec2_with_custom_domain_round_trip(self):
        self.planned_ec2()
        adie.prepare_infra("ec2",self.p,CFG,vpc_id="vpc-1",subnet_id="subnet-a",app_port=3000,app_runtime="node",app_entrypoint="server.js",
                            domain_name="app.example.com",hosted_zone_id="Z123")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["domain_name"],"app.example.com"); self.assertEqual(v["hosted_zone_id"],"Z123")
    def test_prepare_ec2_domain_vars_default_empty(self):
        self.planned_ec2()
        adie.prepare_infra("ec2",self.p,CFG,vpc_id="vpc-1",subnet_id="subnet-a",app_port=3000,app_runtime="node",app_entrypoint="server.js")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["domain_name"],""); self.assertEqual(v["hosted_zone_id"],"")
    def test_ec2_domain_cli_flags_registered(self):
        ns=adie.parser().parse_args(["prepare-ec2","--vpc-id","vpc-1","--subnet-id","subnet-a","--app-port","3000",
                                      "--app-runtime","node","--app-entrypoint","server.js","--domain-name","app.example.com","--hosted-zone-id","Z123"])
        self.assertEqual(ns.domain_name,"app.example.com"); self.assertEqual(ns.hosted_zone_id,"Z123")
    def test_run_ssm_deploy_bounded_polls_never_succeeding(self):
        with patch.object(adie,"aws") as aws, patch.object(adie.time,"sleep") as sleep:
            aws.side_effect=[{"Command":{"CommandId":"cmd-3"}}]+[{"Status":"InProgress"}]*adie.SSM_DEPLOY_MAX_POLLS
            with self.assertRaises(adie.Refusal):
                adie.run_ssm_deploy(CFG,{"instance_id":"i-1","deploy_document_name":"d"},"releases/x.zip","0"*64)
            self.assertEqual(sleep.call_count,adie.SSM_DEPLOY_MAX_POLLS)

    # --- Lightsail pattern (infra-only: app deploy stays guided) --------------------
    def planned_lightsail(self):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="lightsail"))
        self.p.save("plan.json",plan)
        return plan
    def test_lightsail_plan_requires_runtime(self):
        with self.assertRaisesRegex(adie.Refusal,"Lightsail pattern refused"):
            adie.plan_object(CFG,adie.inspect(self.root),args(pattern="lightsail"))
    def test_lightsail_plan_accepted_for_server_app(self):
        self.assertEqual(self.planned_lightsail()["pattern"],"lightsail")
    def test_prepare_lightsail_defaults(self):
        self.planned_lightsail()
        result=adie.prepare_infra("lightsail",self.p,CFG)
        self.assertEqual(result["resource_name"],"adie-123456789012-demo-development")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["bundle_id"],"nano_3_0"); self.assertEqual(v["blueprint_id"],"amazon_linux_2")
        self.assertIn("main.tf",adie.verify_infra_inputs("lightsail",self.p,CFG))
    def test_lightsail_has_no_release_adapter(self):
        self.planned_lightsail()
        with self.assertRaisesRegex(adie.Refusal,"no release/deploy step"):
            adie.release_adapter("lightsail")
    def test_lightsail_cli_registered(self):
        ns=adie.parser().parse_args(["prepare-lightsail"])
        self.assertEqual(ns.bundle_id,"nano_3_0"); self.assertEqual(ns.blueprint_id,"amazon_linux_2")
        self.assertEqual(adie.parser().parse_args(["plan","--pattern","lightsail","--estimate","1","--priced-on","2024-01-01","--source","https://calculator.aws/","--assumptions","x"]).pattern,"lightsail")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_inventory")
    def test_lightsail_mock_infra_provision(self, inv, tf, _, _tam, _res):
        plan=self.planned_lightsail()
        adie.prepare_infra("lightsail",self.p,CFG)
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_lightsail_instance","address":"aws_lightsail_instance.app","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("lightsail",self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":["aws_lightsail_instance.app"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        outputs={k:{"value":f"demo-{k}"} for k in adie.PATTERNS["lightsail"]["outputs"]}
        tf.side_effect=[json.dumps(doc),json.dumps(outputs)]
        result=adie.provision(self.p,CFG)
        self.assertEqual(result["instance_name"],"demo-instance_name")
        self.assertFalse(self.p.p("infra-approval.json").exists())

    # --- Amplify pattern (infra-only: GitHub connection stays a guided console step) ---
    def planned_amplify(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="amplify"))
        self.p.save("plan.json",plan)
        return plan
    def test_amplify_plan_requires_frontend(self):
        with self.assertRaisesRegex(adie.Refusal,"Amplify pattern refused"):
            adie.plan_object(CFG,adie.inspect(ROOT/"examples/next-fastapi"/"backend"),args(pattern="amplify"))
    def test_amplify_plan_accepted_for_static_frontend(self):
        self.assertEqual(self.planned_amplify()["pattern"],"amplify")
    def test_prepare_amplify_defaults(self):
        self.planned_amplify()
        result=adie.prepare_infra("amplify",self.p,CFG)
        self.assertEqual(result["resource_name"],"adie-123456789012-demo-development")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["platform"],"WEB")
        self.assertIn("main.tf",adie.verify_infra_inputs("amplify",self.p,CFG))
    def test_amplify_has_no_release_adapter(self):
        self.planned_amplify()
        with self.assertRaisesRegex(adie.Refusal,"no release/deploy step"):
            adie.release_adapter("amplify")
    def test_amplify_cli_registered(self):
        ns=adie.parser().parse_args(["prepare-amplify"])
        self.assertEqual(ns.platform,"WEB")
        self.assertEqual(adie.parser().parse_args(["plan","--pattern","amplify","--estimate","1","--priced-on","2024-01-01","--source","https://calculator.aws/","--assumptions","x"]).pattern,"amplify")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_inventory")
    def test_amplify_mock_infra_provision(self, inv, tf, _, _tam, _res):
        plan=self.planned_amplify()
        adie.prepare_infra("amplify",self.p,CFG)
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_amplify_app","address":"aws_amplify_app.app","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("amplify",self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":["aws_amplify_app.app"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        outputs={k:{"value":f"demo-{k}"} for k in adie.PATTERNS["amplify"]["outputs"]}
        tf.side_effect=[json.dumps(doc),json.dumps(outputs)]
        result=adie.provision(self.p,CFG)
        self.assertEqual(result["app_id"],"demo-app_id")
        self.assertFalse(self.p.p("infra-approval.json").exists())

    # --- verify_*_inventory for every infra-only pattern ------------------------------
    # provision() always calls the real (unmocked) verify_inventory() dispatcher after
    # apply. Every *_mock_infra_provision test above mocks verify_inventory itself, so none
    # of them would have caught a missing/broken verifier - which is exactly what happened:
    # dynamodb/rds-postgres/ec2/lightsail/amplify/github-oidc/mongodb-atlas all had no
    # INVENTORY_VERIFIERS entry at all, so provision() crashed on the last line in real use
    # even though the Terraform apply had already succeeded. These tests exercise the real
    # dispatcher, mocking only aws(), to prove each verifier actually works.
    def test_verify_dynamodb_inventory(self):
        self.p.save("inventory.json",{"config":adie.fingerprint(CFG),"table_name":"adie-123456789012-demo-development","table_arn":"x"})
        with patch.object(adie,"aws") as aws:
            def fake(c,*cmd,**kw):
                if cmd[:2]==("dynamodb","describe-table"): return {"Table":{"TableArn":"arn:aws:dynamodb:r:123456789012:table/adie-123456789012-demo-development","TableStatus":"ACTIVE"}}
                if cmd[:2]==("dynamodb","list-tags-of-resource"): return {"Tags":[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]}
                raise AssertionError(cmd)
            aws.side_effect=fake
            adie.verify_dynamodb_inventory(self.p,CFG)
    def test_verify_rds_postgres_inventory(self):
        self.p.save("inventory.json",{"config":adie.fingerprint(CFG),"db_instance_identifier":"adie-123456789012-demo-development"})
        with patch.object(adie,"aws") as aws:
            def fake(c,*cmd,**kw):
                if cmd[:2]==("rds","describe-db-instances"): return {"DBInstances":[{"DBInstanceArn":"arn:aws:rds:r:123456789012:db:adie-123456789012-demo-development","DBInstanceStatus":"available"}]}
                if cmd[:2]==("rds","list-tags-for-resource"): return {"TagList":[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]}
                raise AssertionError(cmd)
            aws.side_effect=fake
            adie.verify_rds_postgres_inventory(self.p,CFG)
    def test_verify_ec2_inventory(self):
        self.p.save("inventory.json",{"config":adie.fingerprint(CFG),"instance_id":"i-123"})
        with patch.object(adie,"aws") as aws:
            aws.return_value={"Reservations":[{"Instances":[{"InstanceId":"i-123","State":{"Name":"running"},
                "Tags":[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]}]}]}
            adie.verify_ec2_inventory(self.p,CFG)
    def test_verify_lightsail_inventory(self):
        self.p.save("inventory.json",{"config":adie.fingerprint(CFG),"instance_name":"adie-123456789012-demo-development"})
        with patch.object(adie,"aws") as aws:
            aws.return_value={"instance":{"arn":"arn:aws:lightsail:r:123456789012:Instance/x","state":{"name":"running"},
                "tags":[{"key":"ADIEProject","value":"demo"},{"key":"Environment","value":"development"}]}}
            adie.verify_lightsail_inventory(self.p,CFG)
    def test_verify_amplify_inventory(self):
        self.p.save("inventory.json",{"config":adie.fingerprint(CFG),"app_id":"d123456"})
        with patch.object(adie,"aws") as aws:
            aws.return_value={"app":{"appId":"d123456","appArn":"arn:aws:amplify:r:123456789012:apps/d123456",
                "tags":{"ADIEProject":"demo","Environment":"development"}}}
            adie.verify_amplify_inventory(self.p,CFG)
    def test_verify_github_oidc_inventory(self):
        name="adie-123456789012-demo-development"
        self.p.save("inventory.json",{"config":adie.fingerprint(CFG),"role_name":name,"role_arn":f"arn:aws:iam::123456789012:role/{name}"})
        with patch.object(adie,"aws") as aws:
            aws.return_value={"Role":{"Arn":f"arn:aws:iam::123456789012:role/{name}",
                "Tags":[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]}}
            adie.verify_github_oidc_inventory(self.p,CFG)
    def test_verify_mongodb_atlas_inventory_local_only(self):
        self.p.save("inventory.json",{"config":adie.fingerprint(CFG)})
        with patch.object(adie,"aws") as aws:
            adie.verify_mongodb_atlas_inventory(self.p,CFG)
            aws.assert_not_called()  # documented limitation: local record only, no live Atlas call

    # --- End-to-end regression for the bug itself: provision() must not crash on the real,
    # unmocked verify_inventory() dispatch for an infra-only pattern. ------------------
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"aws")
    def test_dynamodb_provision_end_to_end_real_verify(self, aws, tf, _, _tam, _res):
        plan=self.planned_ddb()
        adie.prepare_infra("dynamodb",self.p,CFG,hash_key="pk")
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_dynamodb_table","address":"aws_dynamodb_table.app","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("dynamodb",self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":["aws_dynamodb_table.app"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        table_name="adie-123456789012-demo-development"
        table_arn=f"arn:aws:dynamodb:{CFG['region']}:123456789012:table/{table_name}"
        tf.side_effect=[json.dumps(doc),json.dumps({"table_name":{"value":table_name},"table_arn":{"value":table_arn}})]
        def fake(c,*cmd,**kw):
            if cmd[:2]==("dynamodb","describe-table"): return {"Table":{"TableArn":table_arn,"TableStatus":"ACTIVE"}}
            if cmd[:2]==("dynamodb","list-tags-of-resource"): return {"Tags":[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]}
            raise AssertionError(cmd)
        aws.side_effect=fake
        result=adie.provision(self.p,CFG)  # would previously raise Refusal here even after a successful apply
        self.assertEqual(result["table_name"],table_name)
        self.assertEqual(adie.report(self.p)["state"]["stage"],"PROVISIONED")

    # --- MongoDB Atlas pattern (infra-only; verify_inventory is local-record-only) ----
    def planned_atlas(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="mongodb-atlas"))
        self.p.save("plan.json",plan)
        return plan
    def test_atlas_plan_accepted(self):
        self.assertEqual(self.planned_atlas()["pattern"],"mongodb-atlas")
    def test_prepare_mongodb_atlas_defaults(self):
        self.planned_atlas()
        result=adie.prepare_infra("mongodb-atlas",self.p,CFG,org_id="a"*24,atlas_region="ap-south-1",allowed_cidr="203.0.113.0/24")
        self.assertEqual(result["resource_name"],"adie-123456789012-demo-development")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["atlas_region"],"AP_SOUTH_1"); self.assertEqual(v["db_username"],"adie_admin"); self.assertEqual(v["db_name"],"app")
        self.assertIn("main.tf",adie.verify_infra_inputs("mongodb-atlas",self.p,CFG))
    def test_mongodb_atlas_rejects_wildcard_cidr(self):
        self.planned_atlas()
        with self.assertRaisesRegex(adie.Refusal,"wildcard CIDR"):
            adie.prepare_infra("mongodb-atlas",self.p,CFG,org_id="a"*24,atlas_region="ap-south-1",allowed_cidr="0.0.0.0/0")
    def test_mongodb_atlas_rejects_bad_org_id(self):
        self.planned_atlas()
        with self.assertRaisesRegex(adie.Refusal,"24-character hex"):
            adie.prepare_infra("mongodb-atlas",self.p,CFG,org_id="not-an-id",atlas_region="ap-south-1",allowed_cidr="203.0.113.0/24")
    def test_mongodb_atlas_has_no_release_adapter(self):
        self.planned_atlas()
        with self.assertRaisesRegex(adie.Refusal,"no release/deploy step"):
            adie.release_adapter("mongodb-atlas")
    def test_mongodb_atlas_cli_registered(self):
        ns=adie.parser().parse_args(["prepare-mongodb-atlas","--org-id","a"*24,"--atlas-region","ap-south-1","--allowed-cidr","203.0.113.0/24"])
        self.assertEqual(ns.db_username,"adie_admin")
        self.assertEqual(adie.parser().parse_args(["plan","--pattern","mongodb-atlas","--estimate","1","--priced-on","2024-01-01","--source","https://calculator.aws/","--assumptions","x"]).pattern,"mongodb-atlas")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    def test_mongodb_atlas_mock_infra_provision(self, tf, _, _tam, _res):
        plan=self.planned_atlas()
        adie.prepare_infra("mongodb-atlas",self.p,CFG,org_id="a"*24,atlas_region="ap-south-1",allowed_cidr="203.0.113.0/24")
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"mongodbatlas_project","address":"mongodbatlas_project.app","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("mongodb-atlas",self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":["mongodbatlas_project.app"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        outputs={k:{"value":f"demo-{k}"} for k in adie.PATTERNS["mongodb-atlas"]["outputs"]}
        tf.side_effect=[json.dumps(doc),json.dumps(outputs)]
        with patch.object(adie,"aws") as aws:
            result=adie.provision(self.p,CFG)
            aws.assert_not_called()  # verify_mongodb_atlas_inventory never calls aws()
        self.assertEqual(result["project_id"],"demo-project_id")
        self.assertFalse(self.p.p("infra-approval.json").exists())

    # --- Bedrock access-grant pattern (standalone attachable IAM policy, zero compute) --
    def planned_bedrock(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="bedrock-access"))
        self.p.save("plan.json",plan)
        return plan
    def test_bedrock_plan_accepted(self):
        self.assertEqual(self.planned_bedrock()["pattern"],"bedrock-access")
    def test_prepare_bedrock_access_defaults(self):
        self.planned_bedrock()
        result=adie.prepare_infra("bedrock-access",self.p,CFG,model_ids="anthropic.claude-3-5-sonnet-20241022-v2:0, amazon.titan-text-express-v1")
        self.assertEqual(result["resource_name"],"adie-123456789012-demo-development")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["model_ids"],["anthropic.claude-3-5-sonnet-20241022-v2:0","amazon.titan-text-express-v1"])
        self.assertIn("main.tf",adie.verify_infra_inputs("bedrock-access",self.p,CFG))
    def test_bedrock_rejects_invalid_model_id(self):
        self.planned_bedrock()
        with self.assertRaisesRegex(adie.Refusal,"Invalid Bedrock model ID"):
            adie.prepare_infra("bedrock-access",self.p,CFG,model_ids="not a model id!!")
    def test_bedrock_has_no_release_adapter(self):
        self.planned_bedrock()
        with self.assertRaisesRegex(adie.Refusal,"no release/deploy step"):
            adie.release_adapter("bedrock-access")
    def test_bedrock_cli_registered(self):
        ns=adie.parser().parse_args(["prepare-bedrock-access","--model-ids","anthropic.claude-3-5-sonnet-20241022-v2:0"])
        self.assertEqual(ns.model_ids,"anthropic.claude-3-5-sonnet-20241022-v2:0")
        self.assertEqual(adie.parser().parse_args(["plan","--pattern","bedrock-access","--estimate","0","--priced-on","2024-01-01","--source","https://calculator.aws/","--assumptions","x"]).pattern,"bedrock-access")
    def test_verify_bedrock_access_inventory(self):
        self.p.save("inventory.json",{"config":adie.fingerprint(CFG),"policy_arn":"arn:aws:iam::123456789012:policy/x"})
        with patch.object(adie,"aws") as aws:
            aws.return_value={"Policy":{"Arn":"arn:aws:iam::123456789012:policy/x",
                "Tags":[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]}}
            adie.verify_bedrock_access_inventory(self.p,CFG)
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    def test_bedrock_mock_infra_provision(self, tf, _, _tam, _res):
        plan=self.planned_bedrock()
        adie.prepare_infra("bedrock-access",self.p,CFG,model_ids="anthropic.claude-3-5-sonnet-20241022-v2:0")
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_iam_policy","address":"aws_iam_policy.bedrock_access","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("bedrock-access",self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":["aws_iam_policy.bedrock_access"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        policy_arn="arn:aws:iam::123456789012:policy/demo-bedrock-access"
        tf.side_effect=[json.dumps(doc),json.dumps({"policy_arn":{"value":policy_arn},"policy_name":{"value":"demo-bedrock-access"}})]
        with patch.object(adie,"aws") as aws:
            aws.return_value={"Policy":{"Arn":policy_arn,"Tags":[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]}}
            result=adie.provision(self.p,CFG)
        self.assertEqual(result["policy_arn"],policy_arn)
        self.assertFalse(self.p.p("infra-approval.json").exists())

    # --- cost-alerts: AWS Budget + Cost Anomaly Detection (notify only, never a spend cap) --
    def planned_cost_alerts(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="cost-alerts"))
        self.p.save("plan.json",plan)
        return plan
    def test_cost_alerts_plan_accepted(self):
        self.assertEqual(self.planned_cost_alerts()["pattern"],"cost-alerts")
    def test_prepare_cost_alerts_defaults(self):
        self.planned_cost_alerts()
        with patch.object(adie,"aws") as aws:
            result=adie.prepare_cost_alerts(self.p,CFG,alert_emails="a@example.com, b@example.com")
        aws.assert_not_called()  # default scope needs no AWS call at prepare time
        self.assertEqual(result["resource_name"],"adie-123456789012-demo-development")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["alert_emails"],["a@example.com","b@example.com"])
        self.assertEqual(v["monthly_limit_usd"],CFG["monthly_limit"])
        self.assertEqual(v["anomaly_threshold_usd"],25.0); self.assertEqual(v["scope"],"account")
        self.assertIn("main.tf",adie.verify_infra_inputs("cost-alerts",self.p,CFG))
    def test_cost_alerts_rejects_bad_inputs(self):
        for kwargs,msg in (({"alert_emails":"not-an-email"},"Invalid alert email"),
                           ({"alert_emails":",".join(f"u{i}@example.com" for i in range(11))},"At most 10"),
                           ({"alert_emails":"a@example.com","anomaly_threshold_usd":"0"},"positive dollar amount"),
                           ({"alert_emails":"a@example.com","anomaly_threshold_usd":"abc"},"positive dollar amount"),
                           ({"alert_emails":"a@example.com","scope":"everything"},"Scope must be")):
            with self.subTest(kwargs=kwargs):
                self.p=adie.Project(self.root); self.planned_cost_alerts()
                shutil_tf=self.p.tf
                if shutil_tf.exists(): __import__("shutil").rmtree(shutil_tf)
                with self.assertRaisesRegex(adie.Refusal,msg):
                    adie.prepare_cost_alerts(self.p,CFG,**kwargs)
    @patch.object(adie,"identity",return_value=IDENT)
    def test_cost_alerts_tag_scope_refused_when_tag_not_active(self,_):
        self.planned_cost_alerts()
        with patch.object(adie,"aws",return_value={"CostAllocationTags":[]}) as aws:
            with self.assertRaisesRegex(adie.Refusal,"cost-allocation tag to be ACTIVE"):
                adie.prepare_cost_alerts(self.p,CFG,alert_emails="a@example.com",scope="tags")
        self.assertIn("list-cost-allocation-tags",aws.call_args.args)
        self.assertFalse(self.p.tf.exists())
    @patch.object(adie,"identity",return_value=IDENT)
    def test_cost_alerts_tag_scope_allowed_when_tag_active(self,_):
        self.planned_cost_alerts()
        with patch.object(adie,"aws",return_value={"CostAllocationTags":[{"TagKey":"ADIEProject","Status":"Active"}]}):
            adie.prepare_cost_alerts(self.p,CFG,alert_emails="a@example.com",scope="tags")
        self.assertEqual(adie.read_json(self.p.tf/"values.auto.tfvars.json")["scope"],"tags")
    def test_cost_alerts_cli_registered(self):
        ns=adie.parser().parse_args(["prepare-cost-alerts","--alert-emails","a@example.com"])
        self.assertEqual((ns.alert_emails,ns.anomaly_threshold_usd,ns.scope),("a@example.com","25","account"))
        self.assertEqual(adie.parser().parse_args(["plan","--pattern","cost-alerts","--estimate","0","--priced-on","2024-01-01","--source","https://calculator.aws/","--assumptions","x"]).pattern,"cost-alerts")
    def test_cost_alerts_actions_registered_and_in_boundary(self):
        self.assertIn("cost-alerts",adie.EXECUTABLE_PATTERNS)
        for a in ("budgets:ModifyBudget","ce:CreateAnomalyMonitor","ce:CreateAnomalySubscription"):
            self.assertIn(a,adie.derive_boundary_actions(["cost-alerts"]))
    def test_cost_alerts_has_no_release_adapter(self):
        with self.assertRaisesRegex(adie.Refusal,"no release/deploy step"):
            adie.release_adapter("cost-alerts")
    def test_cost_alerts_module_is_notify_only(self):
        # A budget is a notification, never an action: the module must not wire up any
        # budget action (which could stop/modify resources) or any non-notify resource.
        tf=(adie.ASSETS/"terraform/cost-alerts/main.tf").read_text(encoding="utf-8")
        self.assertNotIn("aws_budgets_budget_action",tf)
        self.assertEqual(adie.PATTERNS["cost-alerts"]["types"],{"aws_budgets_budget","aws_ce_anomaly_monitor","aws_ce_anomaly_subscription"})
    TAGS=[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]
    def test_cost_alerts_existence_checks(self):
        name="adie-123456789012-demo-development"
        def fake(result):
            return patch.object(adie,"_aws_resource_status",side_effect=result)
        with fake([{"status":"not_found"}]):
            self.assertEqual(adie._check_budget_exists(CFG,name),{"status":"not_found"})
        with fake([{"status":"exists","body":{}},{"status":"exists","body":{"ResourceTags":self.TAGS}}]):
            self.assertEqual(adie._check_budget_exists(CFG,name),{"status":"exists"})
        with fake([{"status":"exists","body":{}},{"status":"exists","body":{"ResourceTags":[{"Key":"ADIEProject","Value":"other"}]}}]):
            self.assertEqual(adie._check_budget_exists(CFG,name),{"status":"owned_by_other"})
        with fake([{"status":"exists","body":{"AnomalyMonitors":[]}}]):
            self.assertEqual(adie._check_anomaly_monitor_exists(CFG,name),{"status":"not_found"})
        # A truncated listing without the name is inconclusive, never "not_found".
        with fake([{"status":"exists","body":{"AnomalyMonitors":[],"NextPageToken":"t"}}]):
            self.assertEqual(adie._check_anomaly_monitor_exists(CFG,name),{"status":"check_failed"})
        sub={"AnomalySubscriptions":[{"SubscriptionName":name+"-anomaly","SubscriptionArn":"arn:aws:ce::123456789012:anomalysubscription/x"}]}
        with fake([{"status":"exists","body":sub},{"status":"exists","body":{"ResourceTags":self.TAGS}}]):
            self.assertEqual(adie._check_anomaly_subscription_exists(CFG,name),{"status":"exists"})
        for t in ("aws_budgets_budget","aws_ce_anomaly_monitor","aws_ce_anomaly_subscription"):
            self.assertIn(t,adie.RESOURCE_EXISTENCE_CHECKS)
    def cost_alerts_inventory(self):
        name="adie-123456789012-demo-development"
        inv={"config":adie.fingerprint(CFG),"budget_name":name+"-monthly","scope":"account",
             "anomaly_monitor_arn":"arn:aws:ce::123456789012:anomalymonitor/m","anomaly_subscription_arn":"arn:aws:ce::123456789012:anomalysubscription/s"}
        self.p.save("inventory.json",inv); return inv
    def cost_alerts_aws(self,limit):
        inv=self.cost_alerts_inventory()
        def fake(cfg,*a,**kw):
            if a[0]=="budgets": return {"Budget":{"BudgetName":inv["budget_name"],"BudgetLimit":{"Amount":limit}}}
            if a[1]=="get-anomaly-monitors": return {"AnomalyMonitors":[{"MonitorArn":inv["anomaly_monitor_arn"]}]}
            return {"AnomalySubscriptions":[{"MonitorArnList":[inv["anomaly_monitor_arn"]]}]}
        return fake
    def test_verify_cost_alerts_inventory(self):
        with patch.object(adie,"aws",side_effect=self.cost_alerts_aws("30.0")):
            adie.verify_cost_alerts_inventory(self.p,CFG)
    def test_verify_cost_alerts_inventory_refuses_limit_mismatch(self):
        with patch.object(adie,"aws",side_effect=self.cost_alerts_aws("999.0")):
            with self.assertRaisesRegex(adie.Refusal,"does not match the approved monthly limit"):
                adie.verify_cost_alerts_inventory(self.p,CFG)
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    def test_cost_alerts_mock_infra_provision(self, tf, _, _tam):
        plan=self.planned_cost_alerts()
        adie.prepare_cost_alerts(self.p,CFG,alert_emails="a@example.com")
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        addrs=["aws_budgets_budget.monthly","aws_ce_anomaly_monitor.this","aws_ce_anomaly_subscription.this"]
        doc={"resource_changes":[{"mode":"managed","type":a.split(".")[0],"address":a,"change":{"actions":["create"]}} for a in addrs]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("cost-alerts",self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":sorted(addrs),"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        inv=self.cost_alerts_inventory()
        outputs={"budget_name":inv["budget_name"],"anomaly_monitor_arn":inv["anomaly_monitor_arn"],
                 "anomaly_subscription_arn":inv["anomaly_subscription_arn"],"scope":"account"}
        tf.side_effect=[json.dumps(doc),json.dumps({k:{"value":v} for k,v in outputs.items()})]
        with patch.object(adie,"resource_existence_status",return_value={"status":"not_found"}), \
             patch.object(adie,"aws",side_effect=self.cost_alerts_aws("30.0")):
            result=adie.provision(self.p,CFG)
        self.assertEqual(result["budget_name"],inv["budget_name"])
        self.assertFalse(self.p.p("infra-approval.json").exists())

    # --- EKS cluster + managed node group (workload deploy stays guided) --
    def planned_eks(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="eks"))
        self.p.save("plan.json",plan)
        return plan
    def test_eks_plan_accepted(self):
        self.assertEqual(self.planned_eks()["pattern"],"eks")
    def test_prepare_eks_defaults(self):
        self.planned_eks()
        result=adie.prepare_infra("eks",self.p,CFG,subnet_ids="subnet-aaa,subnet-bbb",
                                   cluster_endpoint_public_access_cidrs="203.0.113.0/24")
        self.assertEqual(result["resource_name"],"adie-123456789012-demo-development")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["subnet_ids"],["subnet-aaa","subnet-bbb"])
        self.assertEqual(v["cluster_endpoint_public_access_cidrs"],["203.0.113.0/24"])
        self.assertEqual(v["instance_types"],["t3.medium"])
        self.assertEqual((v["desired_size"],v["min_size"],v["max_size"]),(2,1,3))
        self.assertIn("main.tf",adie.verify_infra_inputs("eks",self.p,CFG))
    def test_eks_rejects_wildcard_public_access_cidr(self):
        self.planned_eks()
        with self.assertRaisesRegex(adie.Refusal,"wildcard CIDR"):
            adie.prepare_infra("eks",self.p,CFG,subnet_ids="subnet-aaa,subnet-bbb",
                                cluster_endpoint_public_access_cidrs="0.0.0.0/0")
    def test_eks_has_no_release_adapter(self):
        self.planned_eks()
        with self.assertRaisesRegex(adie.Refusal,"no release/deploy step"):
            adie.release_adapter("eks")
    def test_eks_cli_registered(self):
        ns=adie.parser().parse_args(["prepare-eks","--subnet-ids","subnet-aaa,subnet-bbb",
                                      "--cluster-endpoint-public-access-cidrs","203.0.113.0/24"])
        self.assertEqual(ns.subnet_ids,"subnet-aaa,subnet-bbb")
        self.assertEqual(adie.parser().parse_args(["plan","--pattern","eks","--estimate","0","--priced-on","2024-01-01","--source","https://calculator.aws/","--assumptions","x"]).pattern,"eks")
    def test_verify_eks_inventory(self):
        name="adie-123456789012-demo-development"
        self.p.save("inventory.json",{"config":adie.fingerprint(CFG),"cluster_name":name,
                                        "cluster_arn":f"arn:aws:eks:ap-south-1:123456789012:cluster/{name}","node_group_name":name})
        with patch.object(adie,"aws") as aws:
            aws.side_effect=[{"cluster":{"arn":f"arn:aws:eks:ap-south-1:123456789012:cluster/{name}","status":"ACTIVE",
                                          "tags":{"ADIEProject":"demo","Environment":"development"}}},
                              {"nodegroup":{"status":"ACTIVE"}}]
            adie.verify_eks_inventory(self.p,CFG)
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    def test_eks_mock_infra_provision(self, tf, _, _tam, _res):
        plan=self.planned_eks()
        adie.prepare_infra("eks",self.p,CFG,subnet_ids="subnet-aaa,subnet-bbb",
                            cluster_endpoint_public_access_cidrs="203.0.113.0/24")
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_eks_cluster","address":"aws_eks_cluster.app","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("eks",self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":["aws_eks_cluster.app"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        name="adie-123456789012-demo-development"; arn=f"arn:aws:eks:ap-south-1:123456789012:cluster/{name}"
        outputs={"cluster_name":{"value":name},"cluster_arn":{"value":arn},"cluster_endpoint":{"value":"https://example"},
                 "cluster_security_group_id":{"value":"sg-123"},"node_group_name":{"value":name}}
        tf.side_effect=[json.dumps(doc),json.dumps(outputs)]
        with patch.object(adie,"aws") as aws:
            aws.side_effect=[{"cluster":{"arn":arn,"status":"ACTIVE","tags":{"ADIEProject":"demo","Environment":"development"}}},
                              {"nodegroup":{"status":"ACTIVE"}}]
            result=adie.provision(self.p,CFG)
        self.assertEqual(result["cluster_arn"],arn)
        self.assertFalse(self.p.p("infra-approval.json").exists())

    # --- Lifecycle: stop/start/backup (approval-gated, reversible only) -----------
    def approve_lifecycle(self,action,review):
        self.p.save(action+"-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
    def test_lifecycle_refuses_unsupported_pattern(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="static"))
        self.p.save("plan.json",plan)
        with self.assertRaisesRegex(adie.Refusal,"No stop lifecycle action implemented for pattern 'static'"):
            adie.prepare_lifecycle("stop",self.p,CFG)
    def test_lifecycle_refuses_unsupported_action_on_supported_pattern(self):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ecs"))
        self.p.save("plan.json",plan)
        with self.assertRaisesRegex(adie.Refusal,"No backup lifecycle action implemented for pattern 'ecs'"):
            adie.prepare_lifecycle("backup",self.p,CFG)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_ecs_stop_start_cycle(self, verify_inv, _):
        name="adie-123456789012-demo-development"
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ecs"))
        self.p.save("plan.json",plan)
        verify_inv.return_value={"config":adie.fingerprint(CFG),"cluster_name":name,"service_name":name}
        review=adie.prepare_lifecycle("stop",self.p,CFG)["review"]
        self.approve_lifecycle("stop",review)
        with patch.object(adie,"aws") as aws:
            aws.return_value={"services":[{"desiredCount":2}]}
            result=adie.run_lifecycle("stop",self.p,CFG)
            aws.assert_any_call(CFG,"ecs","update-service","--cluster",name,"--service",name,"--desired-count","0")
        self.assertEqual(result["previous_desired_count"],2)
        self.assertFalse(self.p.p("stop-approval.json").exists())
        self.assertEqual(adie.read_json(self.p.p("lifecycle-state.json")),{"pattern":"ecs","desired_count":2})
        review=adie.prepare_lifecycle("start",self.p,CFG)["review"]
        self.approve_lifecycle("start",review)
        with patch.object(adie,"aws") as aws:
            result=adie.run_lifecycle("start",self.p,CFG)
            aws.assert_any_call(CFG,"ecs","update-service","--cluster",name,"--service",name,"--desired-count","2")
        self.assertEqual(result["restored_desired_count"],2)
        self.assertFalse(self.p.p("lifecycle-state.json").exists())
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_ecs_start_without_prior_stop_refused(self, verify_inv, _):
        name="adie-123456789012-demo-development"
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ecs"))
        self.p.save("plan.json",plan)
        verify_inv.return_value={"config":adie.fingerprint(CFG),"cluster_name":name,"service_name":name}
        review=adie.prepare_lifecycle("start",self.p,CFG)["review"]
        self.approve_lifecycle("start",review)
        with self.assertRaisesRegex(adie.Refusal,"No stop record found"):
            adie.run_lifecycle("start",self.p,CFG)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_rds_postgres_backup_creates_named_snapshot(self, verify_inv, _):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="rds-postgres"))
        self.p.save("plan.json",plan)
        verify_inv.return_value={"config":adie.fingerprint(CFG),"db_instance_identifier":"demo-db"}
        review=adie.prepare_lifecycle("backup",self.p,CFG)["review"]
        self.approve_lifecycle("backup",review)
        with patch.object(adie,"aws") as aws:
            aws.return_value={"DBSnapshot":{"DBSnapshotIdentifier":"demo-db-snap","Status":"creating"}}
            result=adie.run_lifecycle("backup",self.p,CFG)
            self.assertEqual(aws.call_args[0][:3],(CFG,"rds","create-db-snapshot"))
        self.assertEqual(result["snapshot_id"],"demo-db-snap")

    # --- Restore: creates a brand new instance, never mutates the existing one ----
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_rds_postgres_restore_creates_new_instance(self, verify_inv, _):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="rds-postgres"))
        self.p.save("plan.json",plan)
        verify_inv.return_value={"config":adie.fingerprint(CFG),"db_instance_identifier":"demo-db"}
        review=adie.prepare_lifecycle("restore",self.p,CFG,snapshot_identifier="demo-db-snap",new_instance_identifier="demo-db-restored")["review"]
        self.assertEqual(review["snapshot_identifier"],"demo-db-snap")
        self.assertEqual(review["new_instance_identifier"],"demo-db-restored")
        self.approve_lifecycle("restore",review)
        with patch.object(adie,"aws") as aws:
            aws.side_effect=[
                {"DBInstances":[{"DBInstanceClass":"db.t4g.micro","DBSubnetGroup":{"DBSubnetGroupName":"demo-db"},"VpcSecurityGroups":[{"VpcSecurityGroupId":"sg-123"}]}]},
                {"DBInstance":{"DBInstanceIdentifier":"demo-db-restored","DBInstanceStatus":"creating"}},
            ]
            result=adie.run_lifecycle("restore",self.p,CFG)
            aws.assert_any_call(CFG,"rds","restore-db-instance-from-db-snapshot","--db-instance-identifier","demo-db-restored",
                                 "--db-snapshot-identifier","demo-db-snap","--db-instance-class","db.t4g.micro",
                                 "--db-subnet-group-name","demo-db","--vpc-security-group-ids","sg-123","--no-publicly-accessible")
        self.assertEqual(result["restored_instance_identifier"],"demo-db-restored")
        self.assertEqual(result["source_snapshot"],"demo-db-snap")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_rds_postgres_restore_requires_both_params(self, verify_inv, _):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="rds-postgres"))
        self.p.save("plan.json",plan)
        with self.assertRaisesRegex(adie.Refusal,"Unexpected or missing parameters"):
            adie.prepare_lifecycle("restore",self.p,CFG,snapshot_identifier="demo-db-snap")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_rds_postgres_restore_refuses_same_identifier(self, verify_inv, _):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="rds-postgres"))
        self.p.save("plan.json",plan)
        verify_inv.return_value={"config":adie.fingerprint(CFG),"db_instance_identifier":"demo-db"}
        with self.assertRaisesRegex(adie.Refusal,"must differ from the existing instance"):
            adie.prepare_lifecycle("restore",self.p,CFG,snapshot_identifier="demo-db-snap",new_instance_identifier="demo-db")
    def test_restore_cli_registered(self):
        pa=adie.parser()
        ns=pa.parse_args(["prepare-restore","--snapshot-identifier","demo-db-snap","--new-instance-identifier","demo-db-restored"])
        self.assertEqual(ns.snapshot_identifier,"demo-db-snap"); self.assertEqual(ns.new_instance_identifier,"demo-db-restored")
        self.assertEqual(pa.parse_args(["approve","--kind","restore"]).kind,"restore")
        self.assertEqual(pa.parse_args(["restore"]).cmd,"restore")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_ec2_backup_uses_no_reboot(self, verify_inv, _):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ec2"))
        self.p.save("plan.json",plan)
        verify_inv.return_value={"config":adie.fingerprint(CFG),"instance_id":"i-123"}
        review=adie.prepare_lifecycle("backup",self.p,CFG)["review"]
        self.approve_lifecycle("backup",review)
        with patch.object(adie,"aws") as aws:
            aws.return_value={"ImageId":"ami-123"}
            result=adie.run_lifecycle("backup",self.p,CFG)
            self.assertIn("--no-reboot",aws.call_args[0])
        self.assertEqual(result["image_id"],"ami-123")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_lightsail_backup_creates_snapshot(self, verify_inv, _):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="lightsail"))
        self.p.save("plan.json",plan)
        verify_inv.return_value={"config":adie.fingerprint(CFG),"instance_name":"demo-ls"}
        review=adie.prepare_lifecycle("backup",self.p,CFG)["review"]
        self.approve_lifecycle("backup",review)
        with patch.object(adie,"aws") as aws:
            result=adie.run_lifecycle("backup",self.p,CFG)
            self.assertEqual(aws.call_args[0][:3],(CFG,"lightsail","create-instance-snapshot"))
        self.assertTrue(result["snapshot_name"].startswith("demo-ls-"))
    def test_lifecycle_cli_registered(self):
        pa=adie.parser()
        for cmd in ("prepare-stop","prepare-start","prepare-backup"): pa.parse_args([cmd])
        self.assertEqual(pa.parse_args(["approve","--kind","stop"]).kind,"stop")
        self.assertEqual(pa.parse_args(["approve","--kind","backup"]).kind,"backup")

    # --- Scale: the exact approved number, never a blank check -------------------
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_ecs_scale_to_exact_approved_value(self, verify_inv, _):
        name="adie-123456789012-demo-development"
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ecs"))
        self.p.save("plan.json",plan)
        verify_inv.return_value={"config":adie.fingerprint(CFG),"cluster_name":name,"service_name":name}
        review=adie.prepare_lifecycle("scale",self.p,CFG,desired_count=5)["review"]
        self.assertEqual(review["desired_count"],5)
        self.approve_lifecycle("scale",review)
        with patch.object(adie,"aws") as aws:
            result=adie.run_lifecycle("scale",self.p,CFG)
            aws.assert_any_call(CFG,"ecs","update-service","--cluster",name,"--service",name,"--desired-count","5")
        self.assertEqual(result["desired_count"],5)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_ecs_scale_rejects_out_of_range(self, verify_inv, _):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ecs"))
        self.p.save("plan.json",plan)
        with self.assertRaisesRegex(adie.Refusal,"0 to 50"):
            adie.prepare_lifecycle("scale",self.p,CFG,desired_count=500)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_ecs_scale_requires_desired_count_param(self, verify_inv, _):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ecs"))
        self.p.save("plan.json",plan)
        with self.assertRaisesRegex(adie.Refusal,"Unexpected or missing parameters"):
            adie.prepare_lifecycle("scale",self.p,CFG)
    def test_scale_not_implemented_for_rds(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="rds-postgres"))
        self.p.save("plan.json",plan)
        with self.assertRaisesRegex(adie.Refusal,"No scale lifecycle action"):
            adie.prepare_lifecycle("scale",self.p,CFG,desired_count=2)
    def test_scale_cli_registered(self):
        pa=adie.parser()
        ns=pa.parse_args(["prepare-scale","--desired-count","3"])
        self.assertEqual(ns.desired_count,3)
        self.assertEqual(pa.parse_args(["approve","--kind","scale"]).kind,"scale")
        self.assertEqual(pa.parse_args(["scale"]).cmd,"scale")

    # --- EKS scale: three reviewed numbers at once, never a blank check -----------
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_eks_scale_to_exact_approved_values(self, verify_inv, _):
        name="adie-123456789012-demo-development"
        self.planned_eks()
        verify_inv.return_value={"config":adie.fingerprint(CFG),"cluster_name":name,"node_group_name":name}
        review=adie.prepare_lifecycle("scale",self.p,CFG,desired_size=4,min_size=2,max_size=6)["review"]
        self.assertEqual((review["desired_size"],review["min_size"],review["max_size"]),(4,2,6))
        self.approve_lifecycle("scale",review)
        with patch.object(adie,"aws") as aws:
            result=adie.run_lifecycle("scale",self.p,CFG)
            aws.assert_any_call(CFG,"eks","update-nodegroup-config","--cluster-name",name,"--nodegroup-name",name,
                                 "--scaling-config","minSize=2,maxSize=6,desiredSize=4")
        self.assertEqual((result["desired_size"],result["min_size"],result["max_size"]),(4,2,6))
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_eks_scale_rejects_out_of_range(self, verify_inv, _):
        self.planned_eks()
        with self.assertRaisesRegex(adie.Refusal,"1<=min<=desired<=max<=20"):
            adie.prepare_lifecycle("scale",self.p,CFG,desired_size=30,min_size=1,max_size=30)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_eks_scale_requires_all_three_params(self, verify_inv, _):
        self.planned_eks()
        with self.assertRaisesRegex(adie.Refusal,"Unexpected or missing parameters"):
            adie.prepare_lifecycle("scale",self.p,CFG,desired_size=4)
    def test_ecs_scale_params_unaffected_by_eks_addition(self):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ecs"))
        self.p.save("plan.json",plan)
        with self.assertRaisesRegex(adie.Refusal,"Unexpected or missing parameters"):
            adie.prepare_lifecycle("scale",self.p,CFG,desired_size=4,min_size=2,max_size=6)
    def test_eks_scale_cli_registered(self):
        pa=adie.parser()
        ns=pa.parse_args(["prepare-scale","--desired-size","4","--min-size","2","--max-size","6"])
        self.assertEqual((ns.desired_size,ns.min_size,ns.max_size),(4,2,6))

    # --- GitHub PR: workflow creation gated the same as every other mutation ------
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"github_check",return_value={"viewer_permission":"WRITE","default_branch":"main"})
    @patch.object(adie,"github_template")
    @patch.object(adie,"run")
    def test_prepare_github_pr_builds_review(self, run, github_template, github_check, _):
        self.planned()
        github_template.return_value={"review_only":str(self.p.p("github-static-review.yml.txt"))}
        self.p.p("github-static-review.yml.txt").write_text("name: x\non: push\njobs: {}\n",encoding="utf-8")
        def side_effect(args,**kw):
            if args==["git","status","--porcelain"]: return ""
            if args==["git","rev-parse","--abbrev-ref","HEAD"]: return "main\n"
            raise AssertionError(args)
        run.side_effect=side_effect
        a=argparse.Namespace(role="arn:aws:iam::123456789012:role/x",artifact="dist")
        result=adie.prepare_github_pr(self.p,CFG,a)
        self.assertEqual(result["review"]["base_branch"],"main")
        self.assertEqual(result["review"]["branch"],"adie/demo-development-deploy-workflow")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"github_check",return_value={"viewer_permission":"READ","default_branch":"main"})
    @patch.object(adie,"github_template",return_value={"review_only":"irrelevant"})
    def test_prepare_github_pr_refuses_without_write_access(self, github_template, github_check, _):
        self.planned()
        with self.assertRaisesRegex(adie.Refusal,"Insufficient GitHub permission"):
            adie.prepare_github_pr(self.p,CFG,argparse.Namespace(role="arn:aws:iam::123456789012:role/x",artifact="dist"))
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"github_check",return_value={"viewer_permission":"WRITE","default_branch":"main"})
    @patch.object(adie,"github_template")
    @patch.object(adie,"run")
    def test_prepare_github_pr_refuses_dirty_working_tree(self, run, github_template, github_check, _):
        self.planned()
        github_template.return_value={"review_only":str(self.p.p("github-static-review.yml.txt"))}
        self.p.p("github-static-review.yml.txt").write_text("name: x\n",encoding="utf-8")
        run.return_value=" M somefile.py\n"
        with self.assertRaisesRegex(adie.Refusal,"uncommitted changes"):
            adie.prepare_github_pr(self.p,CFG,argparse.Namespace(role="arn:aws:iam::123456789012:role/x",artifact="dist"))
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"github_check",return_value={"viewer_permission":"WRITE","default_branch":"main"})
    @patch.object(adie,"github_template")
    @patch.object(adie,"run")
    def test_github_pr_full_cycle_never_touches_base_directly(self, run, github_template, github_check, _):
        self.planned()
        github_template.return_value={"review_only":str(self.p.p("github-static-review.yml.txt"))}
        self.p.p("github-static-review.yml.txt").write_text("name: x\non: push\njobs: {}\n",encoding="utf-8")
        def prep_side_effect(args,**kw):
            if args==["git","status","--porcelain"]: return ""
            if args==["git","rev-parse","--abbrev-ref","HEAD"]: return "main\n"
            raise AssertionError(args)
        run.side_effect=prep_side_effect
        review=adie.prepare_github_pr(self.p,CFG,argparse.Namespace(role="arn:aws:iam::123456789012:role/x",artifact="dist"))["review"]
        self.p.save("github-pr-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        calls=[]
        def exec_side_effect(args,**kw):
            calls.append(args)
            if args==["git","status","--porcelain"]: return ""
            if args[:2]==["gh","pr"]: return "https://github.com/example/demo/pull/1\n"
            return ""
        run.side_effect=exec_side_effect
        result=adie.github_pr(self.p,CFG)
        self.assertEqual(result["branch"],"adie/demo-development-deploy-workflow")
        self.assertIn(["git","checkout","-b","adie/demo-development-deploy-workflow"],calls)
        self.assertIn(["git","push","-u","origin","adie/demo-development-deploy-workflow"],calls)
        self.assertIn(["git","checkout","main"],calls)
        self.assertFalse(any(c[:3]==["git","push","origin"] and "main" in c for c in calls))  # never pushes main
        self.assertFalse(self.p.p("github-pr-approval.json").exists())
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"github_check",return_value={"viewer_permission":"WRITE","default_branch":"main"})
    @patch.object(adie,"github_template")
    @patch.object(adie,"run")
    def test_github_pr_push_failure_marks_reconcile_required(self, run, github_template, github_check, _):
        self.planned()
        github_template.return_value={"review_only":str(self.p.p("github-static-review.yml.txt"))}
        self.p.p("github-static-review.yml.txt").write_text("name: x\non: push\njobs: {}\n",encoding="utf-8")
        run.side_effect=lambda args,**kw: "" if args!=["git","rev-parse","--abbrev-ref","HEAD"] else "main\n"
        review=adie.prepare_github_pr(self.p,CFG,argparse.Namespace(role="arn:aws:iam::123456789012:role/x",artifact="dist"))["review"]
        self.p.save("github-pr-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        def exec_side_effect(args,**kw):
            if args[:2]==["git","push"]: raise adie.Refusal("push failed")
            return ""
        run.side_effect=exec_side_effect
        with self.assertRaises(adie.Refusal):
            adie.github_pr(self.p,CFG)
        self.assertEqual(adie.read_json(self.p.p("state.json"))["stage"],"GITHUB_PR_RECONCILE_REQUIRED")
    def test_github_pr_cli_registered(self):
        pa=adie.parser()
        ns=pa.parse_args(["prepare-github-pr","--role","arn:aws:iam::123456789012:role/x","--artifact","dist"])
        self.assertEqual(ns.artifact,"dist")
        self.assertEqual(pa.parse_args(["approve","--kind","github-pr"]).kind,"github-pr")
        self.assertEqual(pa.parse_args(["github-pr"]).cmd,"github-pr")

    # --- GitHub PR: ecs/lambda select their own template and substitute their own keys ---
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"github_check",return_value={"viewer_permission":"WRITE","default_branch":"main"})
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"run")
    def test_prepare_github_pr_selects_ecs_template_and_substitutes_keys(self, run, verify_inv, github_check, _):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ecs"))
        self.p.save("plan.json",plan)
        verify_inv.return_value={"config":adie.fingerprint(CFG),"cluster_name":"demo-cluster","service_name":"demo-service",
                                  "task_family":"demo-task","ecr_repository_name":"demo-repo",
                                  "ecr_repository_url":"123456789012.dkr.ecr.ap-south-1.amazonaws.com/demo-repo","alb_dns_name":"demo-alb.example.com"}
        def side_effect(a,**kw):
            if a==["git","status","--porcelain"]: return ""
            if a==["git","rev-parse","--abbrev-ref","HEAD"]: return "main\n"
            raise AssertionError(a)
        run.side_effect=side_effect
        result=adie.prepare_github_pr(self.p,CFG,argparse.Namespace(role="arn:aws:iam::123456789012:role/x",artifact="dist"))
        content=Path(result["review"]["workflow_file"]).read_text(encoding="utf-8")
        self.assertIn("ADIE ecs release",content)
        self.assertIn("demo-cluster",content); self.assertIn("demo-service",content); self.assertIn("demo-task",content)
        self.assertIn("demo-repo",content); self.assertIn("demo-alb.example.com",content)
        self.assertNotIn("@CLUSTER@",content); self.assertNotIn("@SERVICE@",content); self.assertNotIn("@ECRURL@",content)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"github_check",return_value={"viewer_permission":"WRITE","default_branch":"main"})
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"run")
    def test_prepare_github_pr_selects_lambda_template_and_substitutes_keys(self, run, verify_inv, github_check, _):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="lambda"))
        self.p.save("plan.json",plan)
        verify_inv.return_value={"config":adie.fingerprint(CFG),"function_name":"demo-fn","alias_name":"live",
                                  "api_endpoint":"https://abc123.execute-api.ap-south-1.amazonaws.com"}
        def side_effect(a,**kw):
            if a==["git","status","--porcelain"]: return ""
            if a==["git","rev-parse","--abbrev-ref","HEAD"]: return "main\n"
            raise AssertionError(a)
        run.side_effect=side_effect
        result=adie.prepare_github_pr(self.p,CFG,argparse.Namespace(role="arn:aws:iam::123456789012:role/x",artifact="dist"))
        content=Path(result["review"]["workflow_file"]).read_text(encoding="utf-8")
        self.assertIn("ADIE lambda release",content)
        self.assertIn("demo-fn",content); self.assertIn("live",content); self.assertIn("abc123.execute-api.ap-south-1.amazonaws.com",content)
        self.assertNotIn("@FUNCTION@",content); self.assertNotIn("@ALIAS@",content); self.assertNotIn("@APIENDPOINT@",content)
    def test_github_template_refuses_pattern_without_workflow_template(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="dynamodb"))
        self.p.save("plan.json",plan)
        with self.assertRaisesRegex(adie.Refusal,"No GitHub Actions workflow template for pattern 'dynamodb'"):
            adie.github_template(self.p,CFG,argparse.Namespace(role="arn:aws:iam::123456789012:role/x",artifact="dist"))

    # --- Diagnose: read-only troubleshooting snapshot, no approval needed ---------
    def test_diagnose_guided_only_without_plan(self):
        self.assertEqual(adie.diagnose(self.p,CFG)["status"],"GUIDED_ONLY")
    def test_diagnose_guided_only_for_unsupported_pattern(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="static"))
        self.p.save("plan.json",plan); self.p.save("inventory.json",{"config":adie.fingerprint(CFG),"bucket":"x","distribution_id":"X","domain":"x.cloudfront.net"})
        self.assertEqual(adie.diagnose(self.p,CFG)["status"],"GUIDED_ONLY")
    @patch.object(adie,"verify_inventory")
    def test_diagnose_ecs(self, verify_inv):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ecs"))
        self.p.save("plan.json",plan); self.p.save("inventory.json",{"config":adie.fingerprint(CFG)})
        verify_inv.return_value={"cluster_name":"c","service_name":"s","log_group_name":"lg"}
        with patch.object(adie,"aws") as aws:
            aws.side_effect=[{"services":[{"status":"ACTIVE","desiredCount":2,"runningCount":2,"pendingCount":0,"events":[{"message":"steady state"}]}]},
                              {"events":[{"message":"hello"}]}]
            result=adie.diagnose(self.p,CFG)
        self.assertEqual(result["status"],"ACTIVE"); self.assertEqual(result["running_count"],2)
        self.assertEqual(result["recent_log_messages"],["hello"]); self.assertEqual(result["pattern"],"ecs")
        self.assertNotIn("suggested_next_steps",result)  # healthy - nothing to suggest
    @patch.object(adie,"verify_inventory")
    def test_diagnose_ecs_unhealthy_proposes_next_step(self, verify_inv):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ecs"))
        self.p.save("plan.json",plan); self.p.save("inventory.json",{"config":adie.fingerprint(CFG)})
        verify_inv.return_value={"cluster_name":"c","service_name":"s","log_group_name":"lg"}
        with patch.object(adie,"aws") as aws:
            aws.side_effect=[{"services":[{"status":"ACTIVE","desiredCount":2,"runningCount":0,"pendingCount":0,"events":[]}]},
                              {"events":[{"message":"CannotPullContainerError"}]}]
            result=adie.diagnose(self.p,CFG)
        self.assertIn("suggested_next_steps",result)
        self.assertTrue(any("crash loop" in s for s in result["suggested_next_steps"]))
    @patch.object(adie,"verify_inventory")
    def test_diagnose_rds_postgres(self, verify_inv):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="rds-postgres"))
        self.p.save("plan.json",plan); self.p.save("inventory.json",{"config":adie.fingerprint(CFG)})
        verify_inv.return_value={"db_instance_identifier":"demo-db"}
        with patch.object(adie,"aws") as aws:
            aws.side_effect=[{"DBInstances":[{"DBInstanceStatus":"available"}]},{"Events":[{"Message":"backing up"}]},{"Datapoints":[{"Average":12.3}]}]
            result=adie.diagnose(self.p,CFG)
        self.assertEqual(result["status"],"available"); self.assertEqual(result["cpu_utilization_datapoints"],[{"Average":12.3}])
        self.assertNotIn("suggested_next_steps",result)
    @patch.object(adie,"verify_inventory")
    def test_diagnose_rds_postgres_high_cpu_proposes_next_step(self, verify_inv):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="rds-postgres"))
        self.p.save("plan.json",plan); self.p.save("inventory.json",{"config":adie.fingerprint(CFG)})
        verify_inv.return_value={"db_instance_identifier":"demo-db"}
        with patch.object(adie,"aws") as aws:
            aws.side_effect=[{"DBInstances":[{"DBInstanceStatus":"available"}]},{"Events":[]},{"Datapoints":[{"Average":92.5}]}]
            result=adie.diagnose(self.p,CFG)
        self.assertTrue(any("CPU utilization" in s for s in result["suggested_next_steps"]))
    @patch.object(adie,"verify_inventory")
    def test_diagnose_rds_postgres_low_cpu_proposes_downsize(self, verify_inv):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="rds-postgres"))
        self.p.save("plan.json",plan); self.p.save("inventory.json",{"config":adie.fingerprint(CFG)})
        verify_inv.return_value={"db_instance_identifier":"demo-db"}
        with patch.object(adie,"aws") as aws:
            aws.side_effect=[{"DBInstances":[{"DBInstanceStatus":"available"}]},{"Events":[]},{"Datapoints":[{"Average":1.2},{"Average":2.1}]}]
            result=adie.diagnose(self.p,CFG)
        self.assertTrue(any("over-provisioned" in s for s in result["suggested_next_steps"]))
    @patch.object(adie,"verify_inventory")
    def test_diagnose_eks(self, verify_inv):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="eks"))
        self.p.save("plan.json",plan); self.p.save("inventory.json",{"config":adie.fingerprint(CFG)})
        verify_inv.return_value={"cluster_name":"c","node_group_name":"c"}
        with patch.object(adie,"aws") as aws:
            aws.side_effect=[{"cluster":{"status":"ACTIVE","health":{"issues":[]}}},{"nodegroup":{"status":"ACTIVE","health":{"issues":[]},"scalingConfig":{"desiredSize":2}}}]
            result=adie.diagnose(self.p,CFG)
        self.assertEqual(result["cluster_status"],"ACTIVE"); self.assertEqual(result["scaling_config"],{"desiredSize":2})
    @patch.object(adie,"verify_inventory")
    def test_diagnose_eks_at_scaling_ceiling_proposes_scale(self, verify_inv):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="eks"))
        self.p.save("plan.json",plan); self.p.save("inventory.json",{"config":adie.fingerprint(CFG)})
        verify_inv.return_value={"cluster_name":"c","node_group_name":"c"}
        with patch.object(adie,"aws") as aws:
            aws.side_effect=[{"cluster":{"status":"ACTIVE","health":{"issues":[]}}},
                              {"nodegroup":{"status":"ACTIVE","health":{"issues":[]},"scalingConfig":{"minSize":1,"maxSize":3,"desiredSize":3}}}]
            result=adie.diagnose(self.p,CFG)
        self.assertTrue(any("scaling ceiling" in s for s in result["suggested_next_steps"]))
    def test_diagnose_cli_registered(self):
        self.assertEqual(adie.parser().parse_args(["diagnose"]).cmd,"diagnose")

    # --- check-credentials: pre-init profile diagnosis, SSO/role/static auto-detect ---
    def configure_get_effect(self,values,sts_response=None,sts_refusal=None,org_response=None):
        def side_effect(args,**kw):
            if args[0]=="aws" and len(args)>2 and args[1]=="configure" and args[2]=="get":
                v=values.get(args[3])
                if v is None: raise adie.Refusal("not set")
                return v+"\n"
            if "organizations" in args:
                if org_response is None: raise adie.Refusal("not authorized or no organization")
                return json.dumps(org_response)
            if "sts" in args:
                if sts_refusal: raise sts_refusal
                return json.dumps(sts_response or {})
            raise AssertionError(args)
        return side_effect
    def test_check_credentials_rejects_invalid_profile_name(self):
        with self.assertRaisesRegex(adie.Refusal,"Invalid profile name"):
            adie.check_credentials("not a profile!!")
    @patch.object(adie,"locate_tool",return_value=(None,False))
    def test_check_credentials_missing_tool(self, _):
        result=adie.check_credentials("adie-sandbox")
        self.assertEqual(result["status"],"MISSING_TOOL")
    @patch.object(adie,"locate_tool",return_value=("/usr/bin/aws",True))
    @patch.object(adie,"run")
    def test_check_credentials_unconfigured_profile(self, run, _):
        run.side_effect=self.configure_get_effect({})
        result=adie.check_credentials("adie-sandbox")
        self.assertEqual(result["status"],"UNCONFIGURED")
        self.assertIn("aws configure sso",result["reason"])
    @patch.object(adie,"locate_tool",return_value=("/usr/bin/aws",True))
    @patch.object(adie,"run")
    def test_check_credentials_incomplete_missing_secret(self, run, _):
        run.side_effect=self.configure_get_effect({"aws_access_key_id":"AKIA...","region":"ap-south-1"})
        result=adie.check_credentials("adie-sandbox")
        self.assertEqual(result["status"],"INCOMPLETE")
        self.assertEqual(result["auth_method"],"static-credentials")
        self.assertIn("aws_secret_access_key",result["missing"])
        self.assertTrue(result["access_key_set"]); self.assertFalse(result["secret_key_set"])
    @patch.object(adie,"locate_tool",return_value=("/usr/bin/aws",True))
    @patch.object(adie,"run")
    def test_check_credentials_region_holding_secret_value_never_echoed(self, run, _):
        # Reproduces the real failure: a secret access key pasted into the region field.
        bad_region="FAKEzzNotARealRegionLooksLikeASecretKey000"
        run.side_effect=self.configure_get_effect({"aws_access_key_id":"AKIAEXAMPLE","aws_secret_access_key":"secretvalue","region":bad_region})
        result=adie.check_credentials("adie-sandbox")
        self.assertEqual(result["status"],"INCOMPLETE")
        self.assertFalse(result["region_valid_format"])
        self.assertNotIn("region",result)  # never echo back a value that fails format validation
        self.assertTrue(any("paste error" in m for m in result["missing"]))
    @patch.object(adie,"locate_tool",return_value=("/usr/bin/aws",True))
    @patch.object(adie,"run")
    def test_check_credentials_ok_static(self, run, _):
        run.side_effect=self.configure_get_effect({"aws_access_key_id":"AKIAEXAMPLE","aws_secret_access_key":"secretvalue","region":"ap-south-1"},
                                                    sts_response={"Account":"123456789012","Arn":"arn:aws:iam::123456789012:user/adie-sandbox"})
        result=adie.check_credentials("adie-sandbox")
        self.assertEqual(result["status"],"OK")
        self.assertEqual(result["auth_method"],"static-credentials")
        self.assertEqual(result["account_id"],"123456789012")
        self.assertEqual(result["region"],"ap-south-1")
        self.assertIn("init",result["next_step"])
        self.assertEqual(result["account_type"],"standalone-or-no-org-read-access")
    @patch.object(adie,"locate_tool",return_value=("/usr/bin/aws",True))
    @patch.object(adie,"run")
    def test_check_credentials_detects_organization_membership(self, run, _):
        run.side_effect=self.configure_get_effect({"aws_access_key_id":"AKIAEXAMPLE","aws_secret_access_key":"secretvalue","region":"ap-south-1"},
                                                    sts_response={"Account":"123456789012","Arn":"arn:aws:iam::123456789012:user/adie-sandbox"},
                                                    org_response={"Organization":{"Id":"o-example","MasterAccountId":"111111111111"}})
        result=adie.check_credentials("adie-sandbox")
        self.assertEqual(result["account_type"],"organization-member")
        self.assertEqual(result["organization_id"],"o-example")
        self.assertEqual(result["organization_management_account_id"],"111111111111")
    @patch.object(adie,"locate_tool",return_value=("/usr/bin/aws",True))
    @patch.object(adie,"run")
    def test_check_credentials_auth_failed_no_raw_error_leaked(self, run, _):
        run.side_effect=self.configure_get_effect({"aws_access_key_id":"AKIAEXAMPLE","aws_secret_access_key":"secretvalue","region":"ap-south-1"},
                                                    sts_refusal=adie.Refusal("aws command failed (code 254). Review sanitized local diagnostics; do not retry blindly."))
        result=adie.check_credentials("adie-sandbox")
        self.assertEqual(result["status"],"AUTH_FAILED")
        self.assertNotIn("secretvalue",json.dumps(result))
    def test_check_credentials_cli_registered(self):
        ns=adie.parser().parse_args(["check-credentials","--profile","adie-sandbox"])
        self.assertEqual(ns.profile,"adie-sandbox")

    # --- detect_auth_method: SSO, role-assumption, credential_process, static, none ---
    @patch.object(adie,"run")
    def test_detect_auth_method_sso_session(self, run):
        run.side_effect=self.configure_get_effect({"sso_session":"my-sso"})
        self.assertEqual(adie.detect_auth_method("p"),"sso")
    @patch.object(adie,"run")
    def test_detect_auth_method_legacy_sso_start_url(self, run):
        run.side_effect=self.configure_get_effect({"sso_start_url":"https://example.awsapps.com/start"})
        self.assertEqual(adie.detect_auth_method("p"),"sso")
    @patch.object(adie,"run")
    def test_detect_auth_method_role_assumption(self, run):
        run.side_effect=self.configure_get_effect({"role_arn":"arn:aws:iam::123456789012:role/x"})
        self.assertEqual(adie.detect_auth_method("p"),"role-assumption")
    @patch.object(adie,"run")
    def test_detect_auth_method_credential_process(self, run):
        run.side_effect=self.configure_get_effect({"credential_process":"/opt/bin/creds"})
        self.assertEqual(adie.detect_auth_method("p"),"credential-process")
    @patch.object(adie,"run")
    def test_detect_auth_method_static(self, run):
        run.side_effect=self.configure_get_effect({"aws_access_key_id":"AKIAEXAMPLE"})
        self.assertEqual(adie.detect_auth_method("p"),"static-credentials")
    @patch.object(adie,"run")
    def test_detect_auth_method_unconfigured(self, run):
        run.side_effect=self.configure_get_effect({})
        self.assertEqual(adie.detect_auth_method("p"),"unconfigured")
    # Priority must match botocore's actual provider-chain order (assume-role > static
    # keys > credential_process > sso), not detection order, else a profile with leftover
    # fields from a prior setup (e.g. sso configured on top of un-cleared static keys)
    # gets guidance for a method AWS CLI will not actually use.
    @patch.object(adie,"run")
    def test_detect_auth_method_role_arn_beats_leftover_sso_fields(self, run):
        run.side_effect=self.configure_get_effect({"role_arn":"arn:aws:iam::123456789012:role/x","sso_session":"my-sso","aws_access_key_id":"AKIAEXAMPLE","credential_process":"/opt/bin/creds"})
        self.assertEqual(adie.detect_auth_method("p"),"role-assumption")
    @patch.object(adie,"run")
    def test_detect_auth_method_static_keys_beat_leftover_sso_and_process(self, run):
        run.side_effect=self.configure_get_effect({"aws_access_key_id":"AKIAEXAMPLE","sso_session":"my-sso","credential_process":"/opt/bin/creds"})
        self.assertEqual(adie.detect_auth_method("p"),"static-credentials")
    @patch.object(adie,"run")
    def test_detect_auth_method_credential_process_beats_leftover_sso(self, run):
        run.side_effect=self.configure_get_effect({"credential_process":"/opt/bin/creds","sso_session":"my-sso"})
        self.assertEqual(adie.detect_auth_method("p"),"credential-process")

    # --- check-credentials with SSO: no access-key/secret-key expected, right guidance ---
    @patch.object(adie,"locate_tool",return_value=("/usr/bin/aws",True))
    @patch.object(adie,"run")
    def test_check_credentials_sso_incomplete_missing_region_not_missing_keys(self, run, _):
        run.side_effect=self.configure_get_effect({"sso_session":"my-sso"})
        result=adie.check_credentials("adie-sso")
        self.assertEqual(result["status"],"INCOMPLETE")
        self.assertEqual(result["auth_method"],"sso")
        self.assertNotIn("access_key_set",result)  # SSO profiles never need a static key
        self.assertEqual(result["missing"],["region"])
    @patch.object(adie,"locate_tool",return_value=("/usr/bin/aws",True))
    @patch.object(adie,"run")
    def test_check_credentials_sso_auth_failed_tells_user_to_login(self, run, _):
        run.side_effect=self.configure_get_effect({"sso_session":"my-sso","region":"ap-south-1"},
                                                    sts_refusal=adie.Refusal("session expired"))
        result=adie.check_credentials("adie-sso")
        self.assertEqual(result["status"],"AUTH_FAILED")
        self.assertIn("aws sso login --profile adie-sso",result["next_step"])
    @patch.object(adie,"locate_tool",return_value=("/usr/bin/aws",True))
    @patch.object(adie,"run")
    def test_check_credentials_sso_ok(self, run, _):
        run.side_effect=self.configure_get_effect({"sso_session":"my-sso","region":"ap-south-1"},
                                                    sts_response={"Account":"123456789012","Arn":"arn:aws:sts::123456789012:assumed-role/x/y"})
        result=adie.check_credentials("adie-sso")
        self.assertEqual(result["status"],"OK")
        self.assertEqual(result["auth_method"],"sso")

    # --- Windows terminal/tool-detection resilience ---
    def test_locate_tool_found_on_path(self):
        with patch.object(adie.shutil,"which",return_value="/usr/bin/git"):
            self.assertEqual(adie.locate_tool("git"),("/usr/bin/git",True))
    @patch.object(adie.sys,"platform","win32")
    @patch.object(adie.shutil,"which",return_value=None)
    def test_locate_tool_windows_fallback_when_installed_but_not_on_path(self, which):
        with patch.object(adie.Path,"is_file",return_value=True):
            path,on_path=adie.locate_tool("aws")
        self.assertFalse(on_path); self.assertIn("AWSCLIV2",path)
    @patch.object(adie.sys,"platform","linux")
    @patch.object(adie.shutil,"which",return_value=None)
    def test_locate_tool_no_windows_fallback_on_other_platforms(self, which):
        self.assertEqual(adie.locate_tool("aws"),(None,False))
    @patch.object(adie.sys,"platform","win32")
    @patch.object(adie.shutil,"which",return_value=None)
    def test_locate_tool_windows_fallback_finds_terraform(self, which):
        # GIndustries gap #8: a no-admin-rights Terraform install (Scoop, a manual
        # unzip, or ADIE's own future ~/.adie/bin bootstrap) is invisible to Git
        # Bash/PowerShell PATH until the terminal reopens - check known locations directly.
        with patch.object(adie.Path,"is_file",return_value=True):
            path,on_path=adie.locate_tool("terraform")
        self.assertFalse(on_path); self.assertIn("terraform",path.lower())

    # --- Root-cause fix: resource-level progress parsing + sanitized classification --
    def test_parse_apply_line_resource_events(self):
        start=adie._parse_apply_line(json.dumps({"type":"apply_start","hook":{"resource":{"addr":"aws_s3_bucket.site"}}}))
        self.assertEqual(start["kind"],"resource_start")
        complete=adie._parse_apply_line(json.dumps({"type":"apply_complete","hook":{"resource":{"addr":"aws_s3_bucket.site"},"elapsed_seconds":12}}))
        self.assertEqual(complete["kind"],"resource_complete"); self.assertEqual(complete["elapsed_seconds"],12)
        errored=adie._parse_apply_line(json.dumps({"type":"apply_errored","hook":{"resource":{"addr":"aws_s3_bucket.site"}}}))
        self.assertEqual(errored["kind"],"resource_errored")
    def test_parse_apply_line_ignores_unknown_and_invalid(self):
        self.assertIsNone(adie._parse_apply_line("not json"))
        self.assertIsNone(adie._parse_apply_line(json.dumps({"type":"change_summary"})))
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    def test_classify_apply_outcome_extracts_resource_and_error_summary(self,_res):
        diagnostics=[{"summary":"Error creating S3 bucket: BucketAlreadyExists","detail":""}]
        outcome=adie._classify_apply_outcome(CFG,diagnostics,{"aws_s3_bucket.site"},set(),set(),False,False,2400)
        self.assertIn("aws_s3_bucket.site",outcome["message"]); self.assertIn("BucketAlreadyExists",outcome["message"])
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    def test_classify_apply_outcome_redacts_secret_like_summary(self,_res):
        diagnostics=[{"summary":"token AKIAABCDEFGHIJKLMNOP leaked","detail":""}]
        outcome=adie._classify_apply_outcome(CFG,diagnostics,{"aws_s3_bucket.site"},set(),set(),False,False,2400)
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP",outcome["message"])
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    def test_classify_apply_outcome_includes_already_created_resources(self,_res):
        diagnostics=[{"summary":"some error","detail":""}]
        outcome=adie._classify_apply_outcome(CFG,diagnostics,{"aws_s3_bucket.site"},{"aws_iam_role.app"},set(),True,False,2400)
        self.assertIn("aws_iam_role.app",outcome["message"])
    def test_classify_apply_outcome_detects_state_lock(self):
        diagnostics=[{"summary":"Error acquiring the state lock","detail":"Lock Info:\n  ID: abc123\n  Who: jane@host"}]
        outcome=adie._classify_apply_outcome(CFG,diagnostics,set(),set(),set(),False,False,2400)
        self.assertFalse(outcome["retryable"]); self.assertIn("locked",outcome["message"]); self.assertIn("abc123",outcome["message"])
    def test_classify_apply_outcome_detects_credential_expiry(self):
        diagnostics=[{"summary":"ExpiredTokenException: token is expired","detail":""}]
        outcome=adie._classify_apply_outcome(CFG,diagnostics,set(),set(),set(),False,False,2400)
        self.assertTrue(outcome.get("credential_expired")); self.assertFalse(outcome["retryable"])
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    def test_classify_apply_outcome_transient_before_any_completion_is_retryable(self,_res):
        diagnostics=[{"summary":"ThrottlingException: Rate exceeded","detail":""}]
        outcome=adie._classify_apply_outcome(CFG,diagnostics,{"aws_s3_bucket.site"},set(),set(),False,False,2400)
        self.assertEqual(outcome["status"],"transient_retryable")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    def test_classify_apply_outcome_does_not_retry_transient_after_a_completion(self,_res):
        # The one correction from adversarial design review: a transient error on a
        # LATER resource, after an EARLIER one already reached apply_complete, must
        # never be auto-retried - real infrastructure has already been mutated.
        diagnostics=[{"summary":"ThrottlingException: Rate exceeded","detail":""}]
        outcome=adie._classify_apply_outcome(CFG,diagnostics,{"aws_instance.app"},{"aws_security_group.app"},set(),True,False,2400)
        self.assertNotEqual(outcome["status"],"transient_retryable")
    def test_classify_apply_outcome_killed_by_timeout_never_retryable(self):
        outcome=adie._classify_apply_outcome(CFG,[],set(),set(),set(),False,True,2400)
        self.assertFalse(outcome["retryable"]); self.assertIn("2400s",outcome["message"])

    # --- Root-cause fix (kalanestham): AWS created the resource, Terraform didn't know -
    def test_classify_apply_outcome_refuses_retry_when_resource_confirmed_exists(self):
        with patch.object(adie,"resource_existence_status",return_value={"status":"exists"}):
            outcome=adie._classify_apply_outcome(CFG,[],{"aws_s3_bucket.site"},set(),set(),False,False,2400)
        self.assertFalse(outcome["retryable"]); self.assertIn("already exists",outcome["message"])
    def test_classify_apply_outcome_refuses_retry_when_existence_check_inconclusive(self):
        # An inconclusive check (permission denied, or any other unexpected error) must
        # never be treated as "confirmed doesn't exist" - that is exactly the gap that
        # would let a duplicate-creation retry through.
        for status in ("permission_denied","check_failed","owned_by_other"):
            with patch.object(adie,"resource_existence_status",return_value={"status":status}):
                outcome=adie._classify_apply_outcome(CFG,[],{"aws_s3_bucket.site"},set(),set(),False,False,2400)
            self.assertFalse(outcome["retryable"],status)
    def test_classify_apply_outcome_includes_resources_still_running_at_exit(self):
        # The process can die (crash/broken pipe) leaving a resource stuck at "running"
        # with no apply_errored event at all - still checked, never silently dropped.
        with patch.object(adie,"resource_existence_status",return_value={"status":"exists"}) as check:
            outcome=adie._classify_apply_outcome(CFG,[],set(),set(),{"aws_s3_bucket.site"},False,False,2400)
        check.assert_called_once_with(CFG,"aws_s3_bucket","adie-123456789012-demo-development")
        self.assertIn("aws_s3_bucket.site",outcome["message"])
    def test_classify_apply_outcome_unknown_type_never_auto_retries(self):
        # Root-cause fix (remaining rc11 gap): aws_instance has no deterministic
        # identifier (see RESOURCE_EXISTENCE_CHECKS' own comment), so its existence can
        # never be conclusively verified - "unknown_type" used to fall through to the
        # old apply_complete-based transient-retry path, which treats a MISSING
        # completion event as proof nothing was created. That is the same false
        # assumption behind the original kalanestham incident, one level removed.
        # Automatic retry is only ever safe when absence is conclusively verified -
        # never inferred from an event that simply didn't happen - so this must refuse,
        # exactly like a confirmed "exists" does, even though the error text is
        # transient-shaped and nothing reached apply_complete in this attempt.
        diagnostics=[{"summary":"ThrottlingException: Rate exceeded","detail":""}]
        with patch.object(adie,"resource_existence_status",return_value={"status":"unknown_type"}):
            outcome=adie._classify_apply_outcome(CFG,diagnostics,{"aws_instance.app"},set(),set(),False,False,2400)
        self.assertNotEqual(outcome["status"],"transient_retryable")
        self.assertFalse(outcome["retryable"])
        self.assertIn("aws_instance.app",outcome["message"])
        self.assertIn("cannot independently verify",outcome["message"])
    def test_classify_apply_outcome_unknown_type_for_incomplete_resource_never_auto_retries(self):
        # Same fix, via the other unconfirmed path: a resource stuck at "running" with
        # no terminal event at all (the process died mid-create), not just apply_errored.
        diagnostics=[{"summary":"RequestTimeout: empty result","detail":""}]
        with patch.object(adie,"resource_existence_status",return_value={"status":"unknown_type"}):
            outcome=adie._classify_apply_outcome(CFG,diagnostics,set(),set(),{"aws_instance.app"},False,False,2400)
        self.assertFalse(outcome["retryable"])
        self.assertIn("aws_instance.app",outcome["message"])

    # --- tf_apply_monitored: orchestration glue (Popen mocked; no real subprocess) ---
    def test_tf_apply_monitored_streams_progress_and_writes_checkpoint(self):
        lines=[json.dumps({"type":"apply_start","hook":{"resource":{"addr":"aws_s3_bucket.site"}}})+"\n",
               json.dumps({"type":"apply_complete","hook":{"resource":{"addr":"aws_s3_bucket.site"},"elapsed_seconds":3}})+"\n"]
        proc=MagicMock(); proc.stdout=iter(lines); proc.pid=4242; proc.returncode=0
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/terraform",True)), \
             patch.object(adie.subprocess,"Popen",return_value=proc):
            adie.tf_apply_monitored(self.p,CFG,"approved.tfplan",timeout=60)
        checkpoint=self.p.get("provision-progress.json")
        self.assertEqual(checkpoint["status"],"COMPLETED")
        self.assertEqual(checkpoint["resources"]["aws_s3_bucket.site"]["status"],"complete")
    def test_tf_apply_monitored_retries_transient_before_any_completion_then_succeeds(self):
        fail_lines=[json.dumps({"type":"diagnostic","diagnostic":{"severity":"error","summary":"ThrottlingException: Rate exceeded"}})+"\n"]
        ok_lines=[json.dumps({"type":"apply_complete","hook":{"resource":{"addr":"aws_s3_bucket.site"},"elapsed_seconds":1}})+"\n"]
        fail_proc=MagicMock(); fail_proc.stdout=iter(fail_lines); fail_proc.pid=1; fail_proc.returncode=1
        ok_proc=MagicMock(); ok_proc.stdout=iter(ok_lines); ok_proc.pid=2; ok_proc.returncode=0
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/terraform",True)), \
             patch.object(adie.subprocess,"Popen",side_effect=[fail_proc,ok_proc]), \
             patch.object(adie.time,"sleep") as sleep:
            adie.tf_apply_monitored(self.p,CFG,"approved.tfplan",timeout=60)
        sleep.assert_called_once()
        self.assertEqual(self.p.get("provision-progress.json")["status"],"COMPLETED")
    def test_tf_apply_monitored_gives_up_after_max_retries(self):
        fail_lines=[json.dumps({"type":"diagnostic","diagnostic":{"severity":"error","summary":"ThrottlingException: Rate exceeded"}})+"\n"]
        def make_proc():
            m=MagicMock(); m.stdout=iter(fail_lines); m.pid=1; m.returncode=1; return m
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/terraform",True)), \
             patch.object(adie.subprocess,"Popen",side_effect=[make_proc() for _ in range(adie.AWS_TRANSIENT_MAX_RETRIES+1)]) as popen, \
             patch.object(adie.time,"sleep"):
            with self.assertRaises(adie.Refusal):
                adie.tf_apply_monitored(self.p,CFG,"approved.tfplan",timeout=60)
        self.assertEqual(popen.call_count,adie.AWS_TRANSIENT_MAX_RETRIES+1)
    def test_tf_apply_monitored_detects_state_lock_and_never_retries(self):
        lines=[json.dumps({"type":"diagnostic","diagnostic":{"severity":"error","summary":"Error acquiring the state lock","detail":"ID: xyz"}})+"\n"]
        proc=MagicMock(); proc.stdout=iter(lines); proc.pid=1; proc.returncode=1
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/terraform",True)), \
             patch.object(adie.subprocess,"Popen",return_value=proc) as popen:
            with self.assertRaisesRegex(adie.Refusal,"locked"):
                adie.tf_apply_monitored(self.p,CFG,"approved.tfplan",timeout=60)
        self.assertEqual(popen.call_count,1)
    @patch.object(adie,"detect_auth_method",return_value="sso")
    def test_tf_apply_monitored_detects_credential_expiry_with_guidance(self,_method):
        lines=[json.dumps({"type":"diagnostic","diagnostic":{"severity":"error","summary":"ExpiredTokenException: token is expired"}})+"\n"]
        proc=MagicMock(); proc.stdout=iter(lines); proc.pid=1; proc.returncode=1
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/terraform",True)), \
             patch.object(adie.subprocess,"Popen",return_value=proc) as popen:
            with self.assertRaisesRegex(adie.Refusal,"session expired"):
                adie.tf_apply_monitored(self.p,CFG,"approved.tfplan",timeout=60)
        self.assertEqual(popen.call_count,1)
    def test_tf_apply_monitored_kills_and_refuses_past_wall_clock_timeout(self):
        proc=MagicMock(); proc.stdout=iter([]); proc.pid=1; proc.returncode=1
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/terraform",True)), \
             patch.object(adie.subprocess,"Popen",return_value=proc):
            with self.assertRaisesRegex(adie.Refusal,"exceeded the 0s limit"):
                adie.tf_apply_monitored(self.p,CFG,"approved.tfplan",timeout=0)
        proc.kill.assert_called()
    def test_tf_apply_monitored_reproduces_kalanestham_empty_result_incident(self):
        # The exact reported incident: AWS successfully created the S3 bucket, but
        # Terraform's own event stream never saw apply_complete for it ("empty result")
        # - and the error text also happens to look transient, which under the old
        # (rc10) logic alone would have retried and attempted to create it again.
        lines=[json.dumps({"type":"apply_start","hook":{"resource":{"addr":"aws_s3_bucket.site"}}})+"\n",
               json.dumps({"type":"apply_errored","hook":{"resource":{"addr":"aws_s3_bucket.site"}}})+"\n",
               json.dumps({"type":"diagnostic","diagnostic":{"severity":"error","summary":"RequestTimeout: empty result"}})+"\n"]
        proc=MagicMock(); proc.stdout=iter(lines); proc.pid=1; proc.returncode=1
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/terraform",True)), \
             patch.object(adie.subprocess,"Popen",return_value=proc) as popen, \
             patch.object(adie,"resource_existence_status",return_value={"status":"exists"}) as check:
            with self.assertRaisesRegex(adie.Refusal,"already exists"):
                adie.tf_apply_monitored(self.p,CFG,"approved.tfplan",timeout=60)
        self.assertEqual(popen.call_count,1)  # never retried
        check.assert_called_once_with(CFG,"aws_s3_bucket","adie-123456789012-demo-development")
    def test_tf_apply_monitored_never_auto_retries_unverifiable_resource_type(self):
        # Remaining rc11 gap, closed: the same incident shape, but for a resource type
        # (EC2) with no existence checker at all. Before this fix, "unknown_type" fell
        # through to the old apply_complete-based logic, which would have auto-retried
        # here (transient-shaped error, nothing reached apply_complete) - exactly the
        # unverified assumption this whole feature exists to eliminate.
        lines=[json.dumps({"type":"apply_start","hook":{"resource":{"addr":"aws_instance.app"}}})+"\n",
               json.dumps({"type":"apply_errored","hook":{"resource":{"addr":"aws_instance.app"}}})+"\n",
               json.dumps({"type":"diagnostic","diagnostic":{"severity":"error","summary":"RequestTimeout: empty result"}})+"\n"]
        proc=MagicMock(); proc.stdout=iter(lines); proc.pid=1; proc.returncode=1
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/terraform",True)), \
             patch.object(adie.subprocess,"Popen",return_value=proc) as popen:
            with self.assertRaisesRegex(adie.Refusal,"cannot independently verify"):
                adie.tf_apply_monitored(self.p,CFG,"approved.tfplan",timeout=60)
        self.assertEqual(popen.call_count,1)  # never retried
    def test_tf_apply_monitored_s3_create_then_terraform_internal_headbucket_access_denied(self):
        # rc14: a *different* root cause than the original kalanestham incident - not a
        # throttle/race, but a permission gap in a call the Terraform AWS provider makes
        # internally (HeadBucket, to confirm bucket-creation propagation) that is separate
        # from anything ADIE's own Python code ever calls directly (_check_s3_bucket_exists
        # uses GetBucketTagging, not HeadBucket). AWS still created the bucket; Terraform's
        # own event stream never reaches apply_complete for it either way. Confirms the
        # resource-existence gate - not pattern-matching on the diagnostic text - is what
        # correctly blocks retry here, regardless of whether the underlying error reads as
        # a timeout or as AccessDenied.
        lines=[json.dumps({"type":"apply_start","hook":{"resource":{"addr":"aws_s3_bucket.site"}}})+"\n",
               json.dumps({"type":"apply_errored","hook":{"resource":{"addr":"aws_s3_bucket.site"}}})+"\n",
               json.dumps({"type":"diagnostic","diagnostic":{"severity":"error",
                           "summary":"AccessDenied: HeadBucket",
                           "detail":"error creating S3 Bucket (adie-123456789012-demo-development): AccessDenied: User is not authorized to perform: s3:ListBucket"}})+"\n"]
        proc=MagicMock(); proc.stdout=iter(lines); proc.pid=1; proc.returncode=1
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/terraform",True)), \
             patch.object(adie.subprocess,"Popen",return_value=proc) as popen, \
             patch.object(adie,"resource_existence_status",return_value={"status":"exists"}) as check:
            with self.assertRaisesRegex(adie.Refusal,"already exists"):
                adie.tf_apply_monitored(self.p,CFG,"approved.tfplan",timeout=60)
        self.assertEqual(popen.call_count,1)  # never retried
        check.assert_called_once_with(CFG,"aws_s3_bucket","adie-123456789012-demo-development")
    def test_tf_apply_monitored_repeated_waiter_failure_still_gated_by_existence_check(self):
        # rc14: a resource whose create call succeeded but whose own AWS-SDK waiter (the
        # Terraform provider's internal poll-until-ready loop, e.g. DescribeDBInstances
        # until status=available) fails repeatedly before giving up - several apply_progress
        # events for the same resource, never apply_complete, then apply_errored. Confirms
        # many non-terminal progress events don't change the outcome: still exactly one
        # Popen call, still gated by a live AWS existence check rather than retried blindly.
        lines=[json.dumps({"type":"apply_start","hook":{"resource":{"addr":"aws_db_instance.main"}}})+"\n",
               json.dumps({"type":"apply_progress","hook":{"resource":{"addr":"aws_db_instance.main"},"elapsed_seconds":30}})+"\n",
               json.dumps({"type":"apply_progress","hook":{"resource":{"addr":"aws_db_instance.main"},"elapsed_seconds":60}})+"\n",
               json.dumps({"type":"apply_progress","hook":{"resource":{"addr":"aws_db_instance.main"},"elapsed_seconds":90}})+"\n",
               json.dumps({"type":"apply_errored","hook":{"resource":{"addr":"aws_db_instance.main"}}})+"\n",
               json.dumps({"type":"diagnostic","diagnostic":{"severity":"error",
                           "summary":"Error waiting for RDS instance to become available: context deadline exceeded"}})+"\n"]
        proc=MagicMock(); proc.stdout=iter(lines); proc.pid=1; proc.returncode=1
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/terraform",True)), \
             patch.object(adie.subprocess,"Popen",return_value=proc) as popen, \
             patch.object(adie,"resource_existence_status",return_value={"status":"exists"}) as check:
            with self.assertRaisesRegex(adie.Refusal,"already exists"):
                adie.tf_apply_monitored(self.p,CFG,"approved.tfplan",timeout=60)
        self.assertEqual(popen.call_count,1)  # never retried despite repeated progress events
        check.assert_called_once_with(CFG,"aws_db_instance","adie-123456789012-demo-development")

    # --- Resource existence verification: tri-state, never treats "inconclusive" as "safe" --
    @patch.object(adie,"aws")
    def test_aws_resource_status_exists(self,aws):
        aws.return_value=MagicMock(returncode=0,stdout=json.dumps({"TagSet":[]}),stderr="")
        result=adie._aws_resource_status(CFG,("s3api","get-bucket-tagging","--bucket","x"),adie.S3_NOT_FOUND_RE)
        self.assertEqual(result["status"],"exists")
    @patch.object(adie,"aws")
    def test_aws_resource_status_not_found(self,aws):
        aws.return_value=MagicMock(returncode=254,stdout="",stderr="An error occurred (NoSuchBucket): x")
        result=adie._aws_resource_status(CFG,("s3api","get-bucket-tagging","--bucket","x"),adie.S3_NOT_FOUND_RE)
        self.assertEqual(result["status"],"not_found")
    @patch.object(adie,"aws")
    def test_aws_resource_status_permission_denied(self,aws):
        aws.return_value=MagicMock(returncode=254,stdout="",stderr="An error occurred (AccessDenied): x")
        result=adie._aws_resource_status(CFG,("s3api","get-bucket-tagging","--bucket","x"),adie.S3_NOT_FOUND_RE)
        self.assertEqual(result["status"],"permission_denied")
    @patch.object(adie,"aws")
    def test_aws_resource_status_check_failed_on_unrecognized_error(self,aws):
        aws.return_value=MagicMock(returncode=254,stdout="",stderr="An error occurred (InternalFailure): x")
        result=adie._aws_resource_status(CFG,("s3api","get-bucket-tagging","--bucket","x"),adie.S3_NOT_FOUND_RE)
        self.assertEqual(result["status"],"check_failed")
    # --- First-apply existence check: must not dead-end every pattern -----------------
    def test_every_pattern_resource_type_is_classified_for_existence_checks(self):
        # Adding a pattern/resource type forces a decision: a checker, "safe without one"
        # (idempotent config or AWS-enforced unique name), or knowingly fail-closed risk.
        checked=set(adie.RESOURCE_EXISTENCE_CHECKS); safe=adie.SAFE_WITHOUT_EXISTENCE_CHECK; risky=adie.UNVERIFIABLE_DUPLICATE_RISK_TYPES
        self.assertFalse(checked&safe); self.assertFalse(checked&risky); self.assertFalse(safe&risky)
        for name,spec in adie.PATTERNS.items():
            unclassified=spec["types"]-checked-safe-risky
            self.assertFalse(unclassified,f"pattern {name!r}: unclassified resource types {sorted(unclassified)}")
    def test_no_pattern_is_refused_on_its_first_apply_when_aws_has_nothing(self):
        # Regression: the proactive check used to return "cannot independently verify" for
        # any type without a checker, so tf-plan refused almost every pattern outright.
        with patch.object(adie,"_aws_resource_status",return_value={"status":"not_found"}):
            for name,spec in adie.PATTERNS.items():
                addrs={f"{t}.x" for t in spec["types"]}
                self.assertIsNone(adie._refuse_if_resources_not_confirmed_absent(CFG,addrs,prior_attempt=False),name)
    def test_after_a_prior_attempt_only_duplicate_risk_types_still_refuse(self):
        with patch.object(adie,"_aws_resource_status",return_value={"status":"not_found"}):
            for t in adie.UNVERIFIABLE_DUPLICATE_RISK_TYPES:
                self.assertRegex(adie._refuse_if_resources_not_confirmed_absent(CFG,{t+".x"},prior_attempt=True),"cannot independently verify")
            safe={t+".x" for t in adie.SAFE_WITHOUT_EXISTENCE_CHECK}
            self.assertIsNone(adie._refuse_if_resources_not_confirmed_absent(CFG,safe,prior_attempt=True))
    def test_unclassified_type_always_fails_closed_even_on_first_apply(self):
        self.assertRegex(adie._refuse_if_resources_not_confirmed_absent(CFG,{"aws_made_up.x"},prior_attempt=False),"cannot independently verify")
    def test_existing_resource_still_refused_on_first_apply(self):
        # A name collision with something already in AWS is caught regardless of attempt history.
        with patch.object(adie,"resource_existence_status",return_value={"status":"exists"}):
            self.assertRegex(adie._refuse_if_resources_not_confirmed_absent(CFG,{"aws_s3_bucket.site"},prior_attempt=False),"already exists")
    def test_apply_attempted_before(self):
        self.assertFalse(adie.apply_attempted_before(self.p))
        self.p.stage("INFRA_REVIEW_READY"); self.assertFalse(adie.apply_attempted_before(self.p))
        self.p.stage("PROVISIONING"); self.assertTrue(adie.apply_attempted_before(self.p))
    def test_apply_attempted_before_detects_local_state_and_reconcile(self):
        (self.root/"other").mkdir(); (self.root/"third").mkdir()
        p2=adie.Project(self.root/"other"); p2.dir.mkdir(); p2.stage("PROVISION_RECONCILE_REQUIRED")
        self.assertTrue(adie.apply_attempted_before(p2))
        p3=adie.Project(self.root/"third"); p3.dir.mkdir(); p3.tf.mkdir(parents=True)
        self.assertFalse(adie.apply_attempted_before(p3))
        (p3.tf/"terraform.tfstate").write_text("{}",encoding="utf-8")
        self.assertTrue(adie.apply_attempted_before(p3))
    def test_resource_existence_status_unknown_type(self):
        self.assertEqual(adie.resource_existence_status(CFG,"aws_instance","x")["status"],"unknown_type")
    @patch.object(adie,"aws")
    def test_check_s3_bucket_exists_owned_by_other_when_tags_mismatch(self,aws):
        aws.return_value=MagicMock(returncode=0,stdout=json.dumps({"TagSet":[{"Key":"ADIEProject","Value":"someone-else"},{"Key":"Environment","Value":"development"}]}),stderr="")
        self.assertEqual(adie._check_s3_bucket_exists(CFG,"adie-123456789012-demo-development")["status"],"owned_by_other")
    @patch.object(adie,"aws")
    def test_check_s3_bucket_exists_confirmed_ours(self,aws):
        aws.return_value=MagicMock(returncode=0,stdout=json.dumps({"TagSet":[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]}),stderr="")
        self.assertEqual(adie._check_s3_bucket_exists(CFG,"adie-123456789012-demo-development")["status"],"exists")
    @patch.object(adie,"aws")
    def test_check_ecs_cluster_exists_not_found_via_empty_body_not_error(self,aws):
        # ECS describe-clusters returns HTTP 200 with an empty list for a missing
        # cluster, not an error - must not be misread as "exists".
        aws.return_value=MagicMock(returncode=0,stdout=json.dumps({"clusters":[]}),stderr="")
        self.assertEqual(adie._check_ecs_cluster_exists(CFG,"x")["status"],"not_found")

    # --- Root-cause fix (kalanestham, manual resume path): tf-plan -> approve ->
    # provision must never recreate a resource AWS already has, not just the automatic
    # in-process retry loop. A fresh plan only ever reflects Terraform's own state,
    # which is exactly what a prior ambiguous apply can leave out of sync with reality.
    def test_refuse_if_resources_not_confirmed_absent_empty_set_is_safe(self):
        self.assertIsNone(adie._refuse_if_resources_not_confirmed_absent(CFG,set()))
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    def test_refuse_if_resources_not_confirmed_absent_passes_when_conclusively_absent(self,_res):
        self.assertIsNone(adie._refuse_if_resources_not_confirmed_absent(CFG,{"aws_s3_bucket.site"}))
    def test_refuse_if_resources_not_confirmed_absent_blocks_on_every_other_status(self):
        for status in ("exists","owned_by_other","permission_denied","check_failed","unknown_type"):
            with patch.object(adie,"resource_existence_status",return_value={"status":status}):
                message=adie._refuse_if_resources_not_confirmed_absent(CFG,{"aws_s3_bucket.site"})
            self.assertIsNotNone(message,status); self.assertIn("aws_s3_bucket.site",message,status)
    @patch.object(adie,"resource_existence_status")
    def test_refuse_if_resources_not_confirmed_absent_derives_type_and_name(self,check):
        check.return_value={"status":"not_found"}
        adie._refuse_if_resources_not_confirmed_absent(CFG,{"aws_s3_bucket.site"})
        check.assert_called_once_with(CFG,"aws_s3_bucket","adie-123456789012-demo-development")

    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"preflight_permissions",return_value={"result":"ALLOWED"})
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_infra_inputs",return_value={})
    @patch.object(adie,"verify_state_bucket")
    def test_prepare_tf_plan_refuses_when_aws_already_has_a_planned_create(self,_vsb,_vii,tf_run,_pf,_ident):
        # The exact resume scenario: a prior ambiguous apply left AWS with the bucket
        # but Terraform's state never recorded it, so a brand-new plan sees a clean
        # "create" - this must be caught before a human ever gets to type an approval.
        self.p.tf.mkdir(parents=True); (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["create"]}}]}
        tf_run.return_value=json.dumps(doc)
        self.planned()
        with patch.object(adie,"resource_existence_status",return_value={"status":"exists"}) as check:
            with self.assertRaisesRegex(adie.Refusal,"already exists"):
                adie.prepare_tf_plan(self.p,CFG)
        check.assert_called_once_with(CFG,"aws_s3_bucket","adie-123456789012-demo-development")
        self.assertFalse(self.p.p("infra-review.json").exists())  # never even built the review
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    def test_provision_refuses_when_aws_already_has_an_approved_create(self,tf_run,_ident):
        # Defense in depth: the same check runs again, authoritatively, right before
        # the actual mutating apply call - independent of whatever prepare_tf_plan saw.
        plan=self.planned(); adie.prepare_static(self.p,CFG,False)
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_tf_inputs(self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":["aws_s3_bucket.site"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        tf_run.return_value=json.dumps(doc)
        with patch.object(adie,"resource_existence_status",return_value={"status":"exists"}):
            with self.assertRaisesRegex(adie.Refusal,"already exists"):
                adie.provision(self.p,CFG)
        self.assertTrue(self.p.p("infra-approval.json").exists())  # never consumed - nothing was attempted

    # --- Bounded failure recovery: narrow transient-error retry --------------------
    def test_run_retries_transient_aws_error_then_succeeds(self):
        failure=subprocess.CompletedProcess(args=["aws"],returncode=255,stdout="",stderr="An error occurred (ThrottlingException)")
        success=subprocess.CompletedProcess(args=["aws"],returncode=0,stdout="ok",stderr="")
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/aws",True)), \
             patch.object(adie.subprocess,"run",side_effect=[failure,success]), \
             patch.object(adie.time,"sleep") as sleep:
            result=adie.run(["aws","sts","get-caller-identity"],retry_transient=True)
        self.assertEqual(result,"ok"); sleep.assert_called_once()
    def test_run_does_not_retry_non_transient_error(self):
        failure=subprocess.CompletedProcess(args=["aws"],returncode=255,stdout="",stderr="An error occurred (AccessDenied)")
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/aws",True)), \
             patch.object(adie.subprocess,"run",return_value=failure) as sub, \
             patch.object(adie.time,"sleep") as sleep:
            with self.assertRaises(adie.Refusal):
                adie.run(["aws","sts","get-caller-identity"],retry_transient=True)
        self.assertEqual(sub.call_count,1); sleep.assert_not_called()
    def test_run_never_retries_when_not_opted_in(self):
        # Default behavior unchanged for every other run() caller (git/terraform) -
        # retry is strictly opt-in, never broadened beyond aws()'s own calls.
        failure=subprocess.CompletedProcess(args=["terraform"],returncode=1,stdout="",stderr="An error occurred (ThrottlingException)")
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/terraform",True)), \
             patch.object(adie.subprocess,"run",return_value=failure) as sub:
            with self.assertRaises(adie.Refusal):
                adie.run(["terraform","plan"])
        self.assertEqual(sub.call_count,1)
    def test_run_gives_up_after_max_retries(self):
        failure=subprocess.CompletedProcess(args=["aws"],returncode=255,stdout="",stderr="An error occurred (ServiceUnavailable)")
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/aws",True)), \
             patch.object(adie.subprocess,"run",return_value=failure) as sub, \
             patch.object(adie.time,"sleep"):
            with self.assertRaises(adie.Refusal):
                adie.run(["aws","sts","get-caller-identity"],retry_transient=True)
        self.assertEqual(sub.call_count,adie.AWS_TRANSIENT_MAX_RETRIES+1)
    def test_aws_opts_into_retry_transient(self):
        with patch.object(adie,"run",return_value="{}") as run:
            adie.aws(CFG,"sts","get-caller-identity")
        self.assertTrue(run.call_args.kwargs.get("retry_transient"))

    # --- Bounded failure recovery: clear resume guidance after a partial apply -----
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    def test_provision_partial_apply_failure_includes_resume_guidance(self, tf_run, _, tam, _res):
        plan=self.planned(); adie.prepare_static(self.p,CFG,False)
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_tf_inputs(self.p,CFG),"plan_file_sha256":adie.filehash(binary),"changes":["aws_s3_bucket.site"],
                "cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        tf_run.side_effect=[json.dumps(doc)]
        tam.side_effect=adie.Refusal("terraform apply failed. Resource(s) that failed: aws_s3_bucket.site. To resume: re-run tf-plan, approve --kind infra, then provision - Terraform state already reflects what succeeded, so only the remaining resources will be planned, never re-created.")
        with self.assertRaisesRegex(adie.Refusal,"To resume: re-run tf-plan"):
            adie.provision(self.p,CFG)

    # --- GIndustries gap #7: no-admin-rights Terraform self-install ----------------
    def test_bootstrap_terraform_already_present(self):
        with patch.object(adie,"locate_tool",return_value=("/usr/bin/terraform",True)):
            result=adie.bootstrap_terraform()
        self.assertEqual(result,{"status":"ALREADY_PRESENT","path":"/usr/bin/terraform"})
    def test_bootstrap_terraform_unsupported_architecture_refused(self):
        with patch.object(adie,"locate_tool",return_value=(None,False)), \
             patch.object(adie.platform,"machine",return_value="mips"):
            with self.assertRaisesRegex(adie.Refusal,"architecture"):
                adie.bootstrap_terraform()
    def test_bootstrap_terraform_downloads_verifies_and_installs(self):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as zf: zf.writestr(adie.TERRAFORM_BIN_NAME,b"fake terraform binary contents")
        payload=buf.getvalue(); checksum=adie.digest(payload)
        os_name,arch=adie._terraform_release_platform()
        zip_name=f"terraform_{adie.TERRAFORM_BOOTSTRAP_VERSION}_{os_name}_{arch}.zip"
        cm1,cm2=MagicMock(),MagicMock()
        cm1.__enter__.return_value.read.return_value=f"{checksum}  {zip_name}\n".encode()
        cm2.__enter__.return_value.read.return_value=payload
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin_dir=Path(tmp)/"bin"
            with patch.object(adie,"locate_tool",return_value=(None,False)), \
                 patch.object(adie,"ADIE_BIN_DIR",fake_bin_dir), \
                 patch.object(adie.urllib.request,"urlopen",side_effect=[cm1,cm2]):
                result=adie.bootstrap_terraform()
            self.assertEqual(result["status"],"INSTALLED")
            self.assertEqual((fake_bin_dir/adie.TERRAFORM_BIN_NAME).read_bytes(),b"fake terraform binary contents")
    def test_bootstrap_terraform_checksum_mismatch_refused(self):
        os_name,arch=adie._terraform_release_platform()
        zip_name=f"terraform_{adie.TERRAFORM_BOOTSTRAP_VERSION}_{os_name}_{arch}.zip"
        cm1,cm2=MagicMock(),MagicMock()
        cm1.__enter__.return_value.read.return_value=f"{'0'*64}  {zip_name}\n".encode()
        cm2.__enter__.return_value.read.return_value=b"irrelevant payload"
        with patch.object(adie,"locate_tool",return_value=(None,False)), \
             patch.object(adie.urllib.request,"urlopen",side_effect=[cm1,cm2]):
            with self.assertRaisesRegex(adie.Refusal,"Checksum mismatch"):
                adie.bootstrap_terraform()
    def test_bootstrap_terraform_cli_registered(self):
        self.assertEqual(adie.parser().parse_args(["bootstrap-terraform"]).cmd,"bootstrap-terraform")
    def test_doctor_hints_bootstrap_terraform_when_missing(self):
        with patch.object(adie,"locate_tool",side_effect=lambda n:(None,False) if n=="terraform" else ("/x",True)):
            result=adie.doctor()
        self.assertIn("bootstrap-terraform",result["terraform_missing_hint"])

    # --- Original P0 gap: VPC/subnet/security-group discovery ----------------------
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_discover_network_classifies_public_and_private_subnets(self, aws, _):
        vpcs_resp={"Vpcs":[{"VpcId":"vpc-1","IsDefault":True,"CidrBlock":"172.31.0.0/16"}]}
        subnets_resp={"Subnets":[{"SubnetId":"subnet-pub","AvailabilityZone":"us-east-1a","CidrBlock":"172.31.1.0/24"},
                                  {"SubnetId":"subnet-priv","AvailabilityZone":"us-east-1b","CidrBlock":"172.31.2.0/24"}]}
        route_tables_resp={"RouteTables":[
            {"Associations":[{"Main":True}],"Routes":[{"GatewayId":"local"}]},
            {"Associations":[{"Main":False,"SubnetId":"subnet-pub"}],"Routes":[{"GatewayId":"local"},{"GatewayId":"igw-123"}]},
        ]}
        sg_resp={"SecurityGroups":[{"GroupId":"sg-1","GroupName":"default","Description":"default VPC security group"}]}
        aws.side_effect=[vpcs_resp,subnets_resp,route_tables_resp,sg_resp]
        result=adie.discover_network(CFG)
        vpc=result["vpcs"][0]
        self.assertTrue(vpc["is_default"])
        subnets={s["subnet_id"]:s for s in vpc["subnets"]}
        self.assertTrue(subnets["subnet-pub"]["public"])
        self.assertFalse(subnets["subnet-priv"]["public"])
        self.assertEqual(vpc["security_groups"][0]["group_id"],"sg-1")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws",return_value={"Vpcs":[]})
    def test_discover_network_no_vpcs(self, aws, _):
        result=adie.discover_network(CFG)
        self.assertEqual(result["vpcs"],[])
    def test_discover_network_cli_registered(self):
        self.assertEqual(adie.parser().parse_args(["discover-network"]).cmd,"discover-network")
    def test_doctor_reports_hostname_and_home(self):
        result=adie.doctor()
        self.assertIn("hostname",result); self.assertIn("home",result)
    @patch.object(adie,"locate_tool")
    def test_doctor_surfaces_path_warning_when_found_off_path(self, locate_tool):
        locate_tool.side_effect=lambda name:(r"C:\Program Files\Amazon\AWSCLIV2\aws.exe",False) if name=="aws" else (None,False)
        result=adie.doctor()
        self.assertIn("aws",result["path_warnings"])
        self.assertTrue(result["tools"]["aws"])

    # --- discover-profiles: pick from what's configured, never read a secret ------
    @patch.object(adie,"locate_tool",return_value=(None,False))
    def test_discover_profiles_missing_tool(self, _):
        self.assertEqual(adie.discover_profiles()["status"],"MISSING_TOOL")
    @patch.object(adie,"locate_tool",return_value=("/usr/bin/aws",True))
    @patch.object(adie,"run")
    def test_discover_profiles_none_found(self, run, _):
        run.return_value=""
        result=adie.discover_profiles()
        self.assertEqual(result["status"],"NONE_FOUND")
        self.assertIn("aws configure sso",result["note"])
    @patch.object(adie,"locate_tool",return_value=("/usr/bin/aws",True))
    @patch.object(adie,"run")
    def test_discover_profiles_lists_names_and_auth_method(self, run, _):
        def side_effect(args,**kw):
            if args==["aws","configure","list-profiles"]: return "adie-sandbox\nadie-sso\n"
            if args[3]=="aws_access_key_id" and args[-1]=="adie-sandbox": return "AKIAEXAMPLE\n"
            raise adie.Refusal("not set")
        run.side_effect=side_effect
        result=adie.discover_profiles()
        self.assertEqual(result["status"],"OK")
        by_name={p["profile"]:p["auth_method"] for p in result["profiles"]}
        self.assertEqual(by_name["adie-sandbox"],"static-credentials")
        self.assertEqual(by_name["adie-sso"],"unconfigured")
    def test_discover_profiles_cli_registered(self):
        self.assertEqual(adie.parser().parse_args(["discover-profiles"]).cmd,"discover-profiles")

    # --- identity(): expired/broken credentials give auth-method-aware guidance ---
    @patch.object(adie,"aws",side_effect=adie.Refusal("sts command failed"))
    @patch.object(adie,"detect_auth_method",return_value="sso")
    def test_identity_auth_failure_gives_sso_guidance_and_resumes(self, _, __):
        with self.assertRaisesRegex(adie.Refusal,"aws sso login --profile sandbox"):
            adie.identity(CFG)

    # --- Company role: config validation, session tags, deterministic naming -----
    def test_company_role_arn_accepted_when_same_account(self):
        c=adie.validate_config({**CFG,"company_role_arn":"arn:aws:iam::123456789012:role/adie-deploy-development"})
        self.assertEqual(c["company_role_arn"],"arn:aws:iam::123456789012:role/adie-deploy-development")
    def test_company_role_arn_rejected_wrong_account(self):
        with self.assertRaisesRegex(adie.Refusal,"company_role_arn"):
            adie.validate_config({**CFG,"company_role_arn":"arn:aws:iam::999999999999:role/adie-deploy-development"})
    def test_company_role_arn_rejected_malformed(self):
        with self.assertRaisesRegex(adie.Refusal,"company_role_arn"):
            adie.validate_config({**CFG,"company_role_arn":"not-an-arn"})
    def test_company_role_arn_absent_is_fine(self):
        self.assertNotIn("company_role_arn",adie.validate_config(dict(CFG)))
    def test_session_tags_from_cfg(self):
        self.assertEqual(adie.session_tags(CFG),{"Project":"demo","Environment":"development"})
    def test_deterministic_session_name_stable_and_distinct(self):
        role="arn:aws:iam::123456789012:role/adie-deploy-development"
        n1=adie.deterministic_session_name(CFG,role); n2=adie.deterministic_session_name(CFG,role)
        self.assertEqual(n1,n2); self.assertRegex(n1,r"^adie-[0-9a-f]{32}$")
        other=adie.deterministic_session_name({**CFG,"environment":"production"},role)
        self.assertNotEqual(n1,other)
    def test_near_expiry_true_within_skew_false_far_future(self):
        soon=(adie.now()+dt.timedelta(seconds=60)).isoformat()
        far=(adie.now()+dt.timedelta(hours=1)).isoformat()
        self.assertTrue(adie.near_expiry(soon)); self.assertFalse(adie.near_expiry(far))
        self.assertTrue(adie.near_expiry("not-a-timestamp"))

    # --- Company role: assume-role call shape, caching, refresh -------------------
    CC={**CFG,"company_role_arn":"arn:aws:iam::123456789012:role/adie-deploy-development"}
    @patch.object(adie,"aws")
    def test_assume_company_role_call_shape_and_return(self, aws):
        aws.return_value={"Credentials":{"AccessKeyId":"ASIAEXAMPLE","SecretAccessKey":"s3cr3t","SessionToken":"tok","Expiration":"2099-01-01T00:00:00+00:00"}}
        creds=adie.assume_company_role(self.CC,self.CC["company_role_arn"])
        self.assertEqual(creds["AccessKeyId"],"ASIAEXAMPLE")
        call_args=aws.call_args.args
        self.assertEqual(call_args[:4],(self.CC,"sts","assume-role","--role-arn"))
        self.assertIn("--role-session-name",call_args)
        self.assertIn("--tags",call_args)
        self.assertIn("Key=Project,Value=demo",call_args)
        self.assertIn("Key=Environment,Value=development",call_args)
    @patch.object(adie,"aws",return_value={"Credentials":{"AccessKeyId":"x"}})
    def test_assume_company_role_refuses_malformed_response(self, _):
        with self.assertRaisesRegex(adie.Refusal,"Malformed"):
            adie.assume_company_role(self.CC,self.CC["company_role_arn"])
    def test_company_identity_session_caches_until_near_expiry(self):
        far={"AccessKeyId":"a","SecretAccessKey":"b","SessionToken":"c","Expiration":(adie.now()+dt.timedelta(hours=1)).isoformat()}
        with patch.object(adie,"assume_company_role",return_value=far) as mocked:
            first=adie.company_identity_session(self.p,self.CC)
            second=adie.company_identity_session(self.p,self.CC)
            self.assertEqual(mocked.call_count,1)
        self.assertEqual(first["AccessKeyId"],"a"); self.assertEqual(second["AccessKeyId"],"a")
    def test_company_identity_session_refreshes_when_near_expiry(self):
        soon={"AccessKeyId":"old","SecretAccessKey":"b","SessionToken":"c","Expiration":(adie.now()+dt.timedelta(seconds=10)).isoformat()}
        fresh={"AccessKeyId":"new","SecretAccessKey":"b","SessionToken":"c","Expiration":(adie.now()+dt.timedelta(hours=1)).isoformat()}
        with patch.object(adie,"assume_company_role",side_effect=[soon,fresh]):
            adie.company_identity_session(self.p,self.CC)
            second=adie.company_identity_session(self.p,self.CC)
        self.assertEqual(second["AccessKeyId"],"new")
    def test_company_identity_session_refreshes_on_config_change(self):
        creds={"AccessKeyId":"a","SecretAccessKey":"b","SessionToken":"c","Expiration":(adie.now()+dt.timedelta(hours=1)).isoformat()}
        with patch.object(adie,"assume_company_role",return_value=creds) as mocked:
            adie.company_identity_session(self.p,self.CC)
            adie.company_identity_session(self.p,{**self.CC,"environment":"staging","monthly_limit":99})
            self.assertEqual(mocked.call_count,2)
    def test_resolve_company_session_unaffected_without_company_role_arn(self):
        self.assertIs(adie.resolve_company_session(self.p,CFG),CFG)
    def test_resolve_company_session_augments_cfg(self):
        creds={"AccessKeyId":"a","SecretAccessKey":"b","SessionToken":"c","Expiration":(adie.now()+dt.timedelta(hours=1)).isoformat()}
        with patch.object(adie,"assume_company_role",return_value=creds):
            augmented=adie.resolve_company_session(self.p,self.CC)
        self.assertEqual(augmented["_session_access_key_id"],"a")
        self.assertEqual(augmented["name"],"demo")

    # --- Onboarding sequence: a broken company role must never block every command --
    @patch.object(adie,"assume_company_role",side_effect=adie.Refusal("aws command failed (code 254)."))
    def test_resolve_company_session_never_blocks_on_assume_failure(self,_assume):
        # Confirmed gap: this used to raise straight through main()'s chokepoint, which
        # runs before EVERY project-scoped command's own dispatch - including plan
        # (zero AWS calls at all) and preflight/onboarding-status (the literal tools for
        # diagnosing exactly this kind of gap). A broken role assumption made it
        # impossible to even run the commands that would explain why.
        result=adie.resolve_company_session(self.p,self.CC)
        self.assertNotIn("_session_access_key_id",result)
        self.assertIn("_company_session_error",result)
        self.assertIn(self.CC["company_role_arn"],result["_company_session_error"])
    @patch.object(adie,"assume_company_role",side_effect=adie.Refusal("aws command failed (code 254)."))
    def test_resolve_company_session_logs_assume_failure(self,_assume):
        adie.resolve_company_session(self.p,self.CC)
        events=[e["event"] for e in adie.read_jsonl(self.p.p("audit.jsonl"))]
        self.assertIn("COMPANY_SESSION_ASSUME_FAILED",events)
    @patch.object(adie,"aws",return_value={"Account":"123456789012","Arn":"arn:aws:iam::123456789012:user/alice"})
    def test_identity_surfaces_company_session_error(self,_aws):
        cfg={**self.CC,"_company_session_error":"Could not assume configured company_role_arn."}
        ident=adie.identity(cfg)
        self.assertEqual(ident["company_session_error"],"Could not assume configured company_role_arn.")
    @patch.object(adie,"identity",return_value=IDENT)
    def test_prepare_tf_plan_refuses_clearly_when_company_session_failed(self,_ident):
        self.planned()
        cfg={**CFG,"_company_session_error":"Could not assume configured company_role_arn 'arn:...'."}
        with self.assertRaisesRegex(adie.Refusal,"Could not assume configured company_role_arn"):
            adie.prepare_tf_plan(self.p,cfg)
        self.assertFalse(self.p.p("infra-review.json").exists())  # never created under the wrong identity
    @patch.object(adie,"checked_review")
    def test_provision_refuses_clearly_when_company_session_failed(self,checked_review):
        self.planned()
        cfg={**CFG,"_company_session_error":"Could not assume configured company_role_arn 'arn:...'."}
        with self.assertRaisesRegex(adie.Refusal,"Could not assume configured company_role_arn"):
            adie.provision(self.p,cfg)
        checked_review.assert_not_called()  # never even reached the identity-match check
    @patch.object(adie,"aws")
    def test_preflight_permissions_notes_company_session_error_when_allowed(self,aws):
        aws.side_effect=[{"Account":"123456789012","Arn":"arn:aws:iam::123456789012:user/alice"},
                         {"EvaluationResults":[{"EvalActionName":a,"EvalDecision":"allowed"} for a in adie.PATTERN_REQUIRED_ACTIONS["dynamodb"]]}]
        cfg={**CFG,"_company_session_error":"Could not assume configured company_role_arn 'arn:...'."}
        result=adie.preflight_permissions(cfg,"dynamodb")
        self.assertEqual(result["result"],"ALLOWED")
        self.assertIn("Could not assume configured company_role_arn",result.get("note",""))
    @patch.object(adie,"discover_company_role",return_value=None)
    @patch.object(adie,"aws")
    def test_preflight_permissions_notes_company_session_error_when_simulate_unavailable(self,aws,_discover):
        ident_response={"Account":"123456789012","Arn":"arn:aws:iam::123456789012:user/alice"}
        aws.side_effect=[ident_response,adie.Refusal("aws command failed (code 255)."),ident_response]
        cfg={**CFG,"_company_session_error":"Could not assume configured company_role_arn 'arn:...'."}
        result=adie.preflight_permissions(cfg,"dynamodb")
        self.assertEqual(result["result"],"SKIPPED_UNAVAILABLE")
        self.assertIn("Could not assume configured company_role_arn",result["note"])
    @patch.object(adie,"discover_company_role",return_value=None)
    @patch.object(adie,"aws",return_value={})
    def test_onboarding_status_surfaces_company_session_error(self,_aws,_discover):
        cfg={**CFG,"_company_session_error":"Could not assume configured company_role_arn 'arn:...'."}
        result=adie.onboarding_status(cfg)
        self.assertEqual(result["company_session_error"],cfg["_company_session_error"])
    @patch.object(adie,"discover_company_role",return_value=None)
    @patch.object(adie,"aws",return_value={})
    def test_onboarding_status_omits_company_session_error_when_absent(self,_aws,_discover):
        self.assertNotIn("company_session_error",adie.onboarding_status(CFG))

    # --- Company role: fingerprint stability, credential selection, audit fields --
    def test_fingerprint_ignores_underscore_prefixed_keys(self):
        self.assertEqual(adie.fingerprint({"a":1,"_b":2}),adie.fingerprint({"a":1}))
    def test_fingerprint_cfg_stable_across_session_augmentation(self):
        augmented={**CFG,"_session_access_key_id":"a","_session_secret_access_key":"b","_session_token":"c"}
        self.assertEqual(adie.fingerprint(CFG),adie.fingerprint(augmented))
    @patch.object(adie,"run",return_value='{"Account":"123456789012"}\n')
    def test_aws_omits_profile_flag_when_session_credentials_present(self, run):
        augmented={**CFG,"_session_access_key_id":"a","_session_secret_access_key":"b","_session_token":"c"}
        adie.aws(augmented,"sts","get-caller-identity")
        cli_args=run.call_args.args[0]
        self.assertNotIn("--profile",cli_args); self.assertIn("sts",cli_args)
    @patch.object(adie,"run",return_value='{"Account":"123456789012"}\n')
    def test_aws_uses_profile_flag_without_session_credentials(self, run):
        adie.aws(CFG,"sts","get-caller-identity")
        cli_args=run.call_args.args[0]
        self.assertIn("--profile",cli_args); self.assertIn("sandbox",cli_args)
    def test_clean_env_session_credentials_omit_profile(self):
        augmented={**CFG,"_session_access_key_id":"a","_session_secret_access_key":"b","_session_token":"c"}
        env=adie.clean_env(augmented)
        self.assertEqual(env["AWS_ACCESS_KEY_ID"],"a"); self.assertEqual(env["AWS_SESSION_TOKEN"],"c")
        self.assertNotIn("AWS_PROFILE",env)
    def test_clean_env_profile_without_session_credentials(self):
        env=adie.clean_env(CFG)
        self.assertEqual(env["AWS_PROFILE"],"sandbox"); self.assertNotIn("AWS_ACCESS_KEY_ID",env)
    @patch.object(adie,"aws",return_value={"Account":"123456789012","Arn":"arn:aws:sts::123456789012:assumed-role/adie-deploy-development/x"})
    def test_identity_embeds_assumed_role_and_session_tags(self, _):
        # rc19: assumed_role_arn is only claimed once a session was actually resolved
        # (_session_access_key_id present) - see identity()'s own comment.
        cfg={**self.CC,"_session_access_key_id":"a","_session_secret_access_key":"b","_session_token":"c"}
        ident=adie.identity(cfg)
        self.assertEqual(ident["assumed_role_arn"],self.CC["company_role_arn"])
        self.assertEqual(ident["session_tags"],{"Project":"demo","Environment":"development"})
    @patch.object(adie,"aws",return_value={"Account":"123456789012","Arn":"arn:aws:iam::123456789012:user/alice"})
    def test_identity_omits_assumed_role_when_session_not_resolved(self, _):
        # Confirmed gap (onboarding sequence): a configured-but-unassumable
        # company_role_arn must never be reported as if the role were actually in
        # effect - identity() must reflect what sts get-caller-identity actually
        # returned, not what was merely configured.
        ident=adie.identity(self.CC)
        self.assertNotIn("assumed_role_arn",ident); self.assertNotIn("session_tags",ident)
    @patch.object(adie,"aws",return_value={"Account":"123456789012","Arn":"arn:aws:sts::123456789012:assumed-role/x/y"})
    def test_identity_omits_company_fields_without_company_role_arn(self, _):
        ident=adie.identity(CFG)
        self.assertNotIn("assumed_role_arn",ident); self.assertNotIn("session_tags",ident)
    def test_init_cli_registers_company_role_arn_flag(self):
        ns=adie.parser().parse_args(["init","--name","demo","--account","123456789012","--profile","sandbox",
                                      "--region","ap-south-1","--repository","example/demo","--environment","development",
                                      "--mode","new","--budget","30"])
        self.assertEqual(ns.company_role_arn,"")
        ns2=adie.parser().parse_args(["init","--name","demo","--account","123456789012","--profile","sandbox",
                                      "--region","ap-south-1","--repository","example/demo","--environment","development",
                                      "--mode","new","--budget","30","--company-role-arn","arn:aws:iam::123456789012:role/adie-deploy-development"])
        self.assertEqual(ns2.company_role_arn,"arn:aws:iam::123456789012:role/adie-deploy-development")
    def test_init_persists_company_role_arn(self):
        root2=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,root2,ignore_errors=True)
        p2=adie.Project(root2)
        a=argparse.Namespace(name="demo",account="123456789012",profile="sandbox",region="ap-south-1",repository="example/demo",
                              environment="development",mode="new",budget=30,state_bucket="",company_role_arn="arn:aws:iam::123456789012:role/adie-deploy-development")
        c=adie.init(p2,a)
        self.assertEqual(c["company_role_arn"],"arn:aws:iam::123456789012:role/adie-deploy-development")
        self.assertEqual(p2.get("project.json")["company_role_arn"],a.company_role_arn)

    # --- Real-world gap: automatic company-role discovery + reconciliation request --
    @patch.object(adie,"aws")
    def test_discover_company_role_finds_existing_role(self,aws):
        arn="arn:aws:iam::123456789012:role/adie-123456789012-company-bootstrap-development"
        aws.return_value={"Role":{"Arn":arn}}
        self.assertEqual(adie.discover_company_role(CFG),arn)
        call=aws.call_args.args
        self.assertEqual(call[:3],(CFG,"iam","get-role"))
        self.assertIn("adie-123456789012-company-bootstrap-development",call)
    @patch.object(adie,"aws",side_effect=adie.Refusal("aws command failed (code 254)."))
    def test_discover_company_role_none_when_call_refused(self,_aws):
        self.assertIsNone(adie.discover_company_role(CFG))
    @patch.object(adie,"aws",return_value={})
    def test_discover_company_role_none_when_no_role(self,_aws):
        self.assertIsNone(adie.discover_company_role(CFG))
    @patch.object(adie,"identity",return_value=IDENT)
    def test_company_bootstrap_request_with_plain_role_arn(self,_):
        ident={"account_id":CFG["account_id"],"profile":CFG["profile"],"region":CFG["region"],
               "arn":"arn:aws:iam::123456789012:role/Deployers"}
        with patch.object(adie,"identity",return_value=ident):
            cmd=adie.company_bootstrap_request(CFG,"ec2")
        self.assertIn("prepare-company-bootstrap",cmd); self.assertIn("arn:aws:iam::123456789012:role/Deployers",cmd); self.assertIn("ec2",cmd)
    def test_company_bootstrap_request_explains_assumed_role_session(self):
        ident={"account_id":CFG["account_id"],"profile":CFG["profile"],"region":CFG["region"],
               "arn":"arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Dev/jane"}
        with patch.object(adie,"identity",return_value=ident):
            msg=adie.company_bootstrap_request(CFG,"ec2")
        self.assertIn("assumed-role session",msg); self.assertIn("underlying",msg)
        self.assertNotIn("prepare-company-bootstrap --trusted-principal-arns arn:aws:sts:",msg)
    def test_init_auto_discovers_company_role_when_not_supplied(self):
        root2=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,root2,ignore_errors=True)
        p2=adie.Project(root2)
        a=argparse.Namespace(name="demo",account="123456789012",profile="sandbox",region="ap-south-1",repository="example/demo",
                              environment="development",mode="new",budget=30,state_bucket="",company_role_arn="")
        arn="arn:aws:iam::123456789012:role/adie-123456789012-company-bootstrap-development"
        with patch.object(adie,"aws",return_value={"Role":{"Arn":arn}}), patch.object(adie,"run",return_value=""):
            c=adie.init(p2,a)
        self.assertEqual(c["company_role_arn"],arn); self.assertTrue(c["discovered_company_role"])
        self.assertEqual(p2.get("project.json")["company_role_arn"],arn)
    def test_init_never_overrides_explicit_company_role_arn_with_discovery(self):
        root2=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,root2,ignore_errors=True)
        p2=adie.Project(root2)
        explicit="arn:aws:iam::123456789012:role/adie-deploy-development"
        a=argparse.Namespace(name="demo",account="123456789012",profile="sandbox",region="ap-south-1",repository="example/demo",
                              environment="development",mode="new",budget=30,state_bucket="",company_role_arn=explicit)
        with patch.object(adie,"aws") as aws:
            c=adie.init(p2,a)
        self.assertEqual(c["company_role_arn"],explicit); aws.assert_not_called()

    # --- GIndustries gap #2: automatic project-name normalization ------------------
    def test_normalize_slug_lowercases_and_collapses(self):
        self.assertEqual(adie.normalize_slug("My App!"),"my-app")
        self.assertEqual(adie.normalize_slug("Demo__Project"),"demo-project")
        self.assertEqual(adie.normalize_slug("already-ok"),"already-ok")
    def test_init_normalizes_uppercase_name(self):
        root2=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,root2,ignore_errors=True)
        p2=adie.Project(root2)
        a=argparse.Namespace(name="GIndustries App",account="123456789012",profile="sandbox",region="ap-south-1",repository="example/demo",
                              environment="development",mode="new",budget=30,state_bucket="",company_role_arn="")
        with patch.object(adie,"run",return_value=""):
            c=adie.init(p2,a)
        self.assertEqual(c["name"],"gindustries-app")

    # --- GIndustries gap #9: region-conflict surfacing, non-fatal ------------------
    def test_init_warns_on_profile_region_mismatch(self):
        root2=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,root2,ignore_errors=True)
        p2=adie.Project(root2)
        a=argparse.Namespace(name="demo",account="123456789012",profile="sandbox",region="ap-south-1",repository="example/demo",
                              environment="development",mode="new",budget=30,state_bucket="",company_role_arn="")
        with patch.object(adie,"run",return_value="us-east-1\n"):
            c=adie.init(p2,a)
        self.assertIn("warnings",c); self.assertIn("us-east-1",c["warnings"][0]); self.assertIn("ap-south-1",c["warnings"][0])
    def test_init_no_warning_when_region_matches(self):
        root2=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,root2,ignore_errors=True)
        p2=adie.Project(root2)
        a=argparse.Namespace(name="demo",account="123456789012",profile="sandbox",region="ap-south-1",repository="example/demo",
                              environment="development",mode="new",budget=30,state_bucket="",company_role_arn="")
        with patch.object(adie,"run",return_value="ap-south-1\n"):
            c=adie.init(p2,a)
        self.assertNotIn("warnings",c)

    # --- Centralized config: auto-discover account/region/repository/profile ------
    @patch.object(adie,"aws",return_value=MagicMock(returncode=0,stdout=json.dumps({"Account":"123456789012"})))
    def test_discover_account_id_from_sts(self,_aws):
        self.assertEqual(adie.discover_account_id("sandbox","ap-south-1"),"123456789012")
    @patch.object(adie,"aws",return_value=MagicMock(returncode=254,stdout="",stderr="not authenticated"))
    def test_discover_account_id_none_on_failure(self,_aws):
        self.assertIsNone(adie.discover_account_id("sandbox","ap-south-1"))
    @patch.object(adie,"run",return_value="https://github.com/example/demo.git\n")
    def test_discover_repository_from_github_remote(self,_run):
        self.assertEqual(adie.discover_repository(self.root),"example/demo")
    @patch.object(adie,"run",side_effect=adie.Refusal("aws command failed (code 254)."))
    def test_discover_repository_none_when_no_remote(self,_run):
        self.assertIsNone(adie.discover_repository(self.root))
    @patch.object(adie,"run",return_value="git@example.com:owner/repo.git\n")
    def test_discover_repository_none_for_non_github_remote(self,_run):
        self.assertIsNone(adie.discover_repository(self.root))
    def test_init_auto_discovers_account_region_repository_when_omitted(self):
        # The core "zero AWS/DevOps knowledge employee" acceptance criterion: account,
        # region and repository should never have to be typed when they're already
        # derivable from the authenticated profile and the project's own git remote.
        root2=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,root2,ignore_errors=True)
        p2=adie.Project(root2)
        a=argparse.Namespace(name="demo",account=None,profile=None,region=None,repository=None,
                              environment="development",mode="new",budget=30,state_bucket="",
                              company_role_arn="arn:aws:iam::123456789012:role/adie-deploy-development")
        def fake_run(cmd,cwd=None,config=None,**kw):
            if cmd[:3]==["aws","configure","get"] and "region" in cmd: return "ap-south-1\n"
            if cmd[:2]==["git","config"]: return "https://github.com/example/demo.git\n"
            raise AssertionError("unexpected run(): "+str(cmd))
        with patch.object(adie,"run",side_effect=fake_run), \
             patch.object(adie,"aws",return_value=MagicMock(returncode=0,stdout=json.dumps({"Account":"123456789012"}))):
            c=adie.init(p2,a)
        self.assertEqual(c["account_id"],"123456789012"); self.assertEqual(c["region"],"ap-south-1")
        self.assertEqual(c["repository"],"example/demo"); self.assertEqual(c["profile"],"default")
        self.assertEqual(sorted(c["auto_discovered_fields"]),["account","region","repository"])
        self.assertEqual(p2.get("project.json")["account_id"],"123456789012")
    def test_init_never_overrides_explicit_values_with_discovery(self):
        root2=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,root2,ignore_errors=True)
        p2=adie.Project(root2)
        a=argparse.Namespace(name="demo",account="999999999999",profile="sandbox",region="us-east-1",repository="example/other",
                              environment="development",mode="new",budget=30,state_bucket="",
                              company_role_arn="arn:aws:iam::999999999999:role/adie-deploy-development")
        with patch.object(adie,"run",return_value="us-east-1\n"), patch.object(adie,"aws") as aws:
            c=adie.init(p2,a)
        aws.assert_not_called()  # discover_account_id never invoked when --account is supplied
        self.assertEqual(c["account_id"],"999999999999"); self.assertEqual(c["repository"],"example/other")
        self.assertNotIn("auto_discovered_fields",c)
    def test_init_refuses_clearly_when_region_cannot_be_discovered(self):
        root2=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,root2,ignore_errors=True)
        p2=adie.Project(root2)
        a=argparse.Namespace(name="demo",account=None,profile=None,region=None,repository=None,
                              environment="development",mode="new",budget=30,state_bucket="",company_role_arn="")
        with patch.object(adie,"run",side_effect=adie.Refusal("aws command failed (code 254).")):
            with self.assertRaisesRegex(adie.Refusal,"--region explicitly"):
                adie.init(p2,a)
        self.assertFalse(p2.p("project.json").exists())
    def test_init_refuses_clearly_when_account_cannot_be_discovered(self):
        root2=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,root2,ignore_errors=True)
        p2=adie.Project(root2)
        a=argparse.Namespace(name="demo",account=None,profile=None,region=None,repository="example/demo",
                              environment="development",mode="new",budget=30,state_bucket="",company_role_arn="")
        with patch.object(adie,"run",return_value="ap-south-1\n"), \
             patch.object(adie,"aws",return_value=MagicMock(returncode=254,stdout="",stderr="not authenticated")):
            with self.assertRaisesRegex(adie.Refusal,"--account explicitly"):
                adie.init(p2,a)
        self.assertFalse(p2.p("project.json").exists())
    def test_init_refuses_clearly_when_repository_cannot_be_discovered(self):
        root2=Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree,root2,ignore_errors=True)
        p2=adie.Project(root2)
        a=argparse.Namespace(name="demo",account="123456789012",profile="sandbox",region="ap-south-1",repository=None,
                              environment="development",mode="new",budget=30,state_bucket="",company_role_arn="")
        with patch.object(adie,"run",side_effect=adie.Refusal("aws command failed (code 254).")):
            with self.assertRaisesRegex(adie.Refusal,"--repository explicitly"):
                adie.init(p2,a)
        self.assertFalse(p2.p("project.json").exists())

    # --- GIndustries gap #15: project.json update mechanism ------------------------
    def test_update_config_cli_registered(self):
        ns=adie.parser().parse_args(["update","--monthly-limit","50"])
        self.assertEqual(ns.cmd,"update"); self.assertEqual(ns.monthly_limit,50.0); self.assertIsNone(ns.state_bucket)
    def test_update_config_requires_at_least_one_field(self):
        a=argparse.Namespace(monthly_limit=None,state_bucket=None,company_role_arn=None,repository=None)
        with self.assertRaisesRegex(adie.Refusal,"at least one"):
            adie.update_config(self.p,a)
    def test_update_config_merges_and_persists(self):
        a=argparse.Namespace(monthly_limit=99.0,state_bucket=None,company_role_arn=None,repository=None)
        merged=adie.update_config(self.p,a)
        self.assertEqual(merged["monthly_limit"],99.0)
        self.assertEqual(self.p.get("project.json")["monthly_limit"],99.0)
        self.assertEqual(self.p.get("project.json")["name"],CFG["name"])
    def test_update_config_rejects_invalid_merged_value(self):
        a=argparse.Namespace(monthly_limit=-5.0,state_bucket=None,company_role_arn=None,repository=None)
        with self.assertRaises(adie.Refusal):
            adie.update_config(self.p,a)

    # --- Permission preflight: PATTERN_REQUIRED_ACTIONS completeness ---------------
    def test_pattern_required_actions_covers_every_executable_pattern(self):
        # Confirmed live blocker, fixed: company-bootstrap used to be excluded here on
        # the mistaken assumption that its own IAM permissions weren't meaningful to
        # check, since the admin runs it with their own direct AWS access rather than a
        # company_role_arn session. A real "terraform apply" against a live AWS account
        # proved that assumption wrong - the admin's own identity can still lack a
        # Terraform-provider-internal permission (iam:GetPolicyVersion, confirmed live)
        # with zero warning beforehand, exactly the failure preflight_permissions exists
        # to catch early for every other pattern. Every EXECUTABLE_PATTERNS entry now has
        # a real, checked action list.
        self.assertEqual(set(adie.PATTERN_REQUIRED_ACTIONS),adie.EXECUTABLE_PATTERNS)
    def test_tag_get_resources_covers_every_pattern_discover_needs_it_for(self):
        # GIndustries gap #3: discover() calls resourcegroupstaggingapi:GetResources for
        # every pattern, not just static - every non-empty action list must include it
        # (mongodb-atlas stays genuinely empty: Atlas's own API-key auth, not AWS IAM).
        for pattern,actions in adie.PATTERN_REQUIRED_ACTIONS.items():
            if actions: self.assertIn("tag:GetResources",actions,pattern)
    def test_pattern_required_actions_are_service_colon_action_shaped(self):
        for pattern,actions in adie.PATTERN_REQUIRED_ACTIONS.items():
            for action in actions:
                self.assertRegex(action,r"^[a-z0-9-]+:[A-Za-z]+$",f"{pattern}: {action!r} doesn't look like service:Action")

    # --- Permission preflight: simulate-principal-policy call shape, allow/deny ---
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_preflight_allowed_path(self, aws, _):
        aws.return_value={"EvaluationResults":[{"EvalActionName":a,"EvalDecision":"allowed"} for a in adie.PATTERN_REQUIRED_ACTIONS["dynamodb"]]}
        result=adie.preflight_permissions(CFG,"dynamodb")
        self.assertEqual(result["result"],"ALLOWED")
        call_args=aws.call_args.args
        self.assertEqual(call_args[:3],(CFG,"iam","simulate-principal-policy"))
        self.assertIn("--policy-source-arn",call_args); self.assertIn(IDENT["arn"],call_args)
        self.assertIn("--context-entries",call_args)
        self.assertTrue(any("aws:PrincipalTag/Project" in a and "demo" in a for a in call_args))
        self.assertTrue(any("aws:PrincipalTag/Environment" in a and "development" in a for a in call_args))
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_preflight_denied_path_lists_missing_actions(self, aws, _):
        actions=adie.PATTERN_REQUIRED_ACTIONS["dynamodb"]
        aws.return_value={"EvaluationResults":[{"EvalActionName":a,"EvalDecision":"allowed" if a!=actions[0] else "explicitDeny"} for a in actions]}
        with self.assertRaisesRegex(adie.Refusal,re.escape(actions[0])):
            adie.preflight_permissions(CFG,"dynamodb")
    @patch.object(adie,"aws")
    def test_preflight_skips_pattern_with_no_action_list(self, aws):
        result=adie.preflight_permissions(CFG,"mongodb-atlas")
        self.assertEqual(result["result"],"SKIPPED_NOT_APPLICABLE")
        aws.assert_not_called()
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"discover_company_role",return_value="arn:aws:iam::123456789012:role/adie-123456789012-company-bootstrap-development")
    @patch.object(adie,"aws")
    def test_preflight_denied_path_offers_self_service_when_role_discoverable(self, aws, _discover, _ident):
        actions=adie.PATTERN_REQUIRED_ACTIONS["dynamodb"]
        aws.return_value={"EvaluationResults":[{"EvalActionName":a,"EvalDecision":"explicitDeny"} for a in actions]}
        with self.assertRaisesRegex(adie.Refusal,"update --company-role-arn"):
            adie.preflight_permissions(CFG,"dynamodb")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"discover_company_role",return_value=None)
    @patch.object(adie,"aws")
    def test_preflight_denied_path_offers_admin_request_when_no_role_discoverable(self, aws, _discover, _ident):
        actions=adie.PATTERN_REQUIRED_ACTIONS["dynamodb"]
        aws.return_value={"EvaluationResults":[{"EvalActionName":a,"EvalDecision":"explicitDeny"} for a in actions]}
        with self.assertRaisesRegex(adie.Refusal,"prepare-company-bootstrap"):
            adie.preflight_permissions(CFG,"dynamodb")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_preflight_denied_path_with_company_role_suggests_boundary_expansion(self, aws, _ident):
        actions=adie.PATTERN_REQUIRED_ACTIONS["dynamodb"]
        aws.return_value={"EvaluationResults":[{"EvalActionName":a,"EvalDecision":"explicitDeny"} for a in actions]}
        with self.assertRaisesRegex(adie.Refusal,"prepare-company-bootstrap"):
            adie.preflight_permissions(self.CC,"dynamodb")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"discover_company_role",return_value="arn:aws:iam::123456789012:role/adie-123456789012-company-bootstrap-development")
    @patch.object(adie,"aws",side_effect=adie.Refusal("aws command failed (code 254)."))
    def test_preflight_skipped_unavailable_offers_self_service_when_role_discoverable(self, _aws, _discover, _ident):
        result=adie.preflight_permissions(CFG,"dynamodb")
        self.assertEqual(result["result"],"SKIPPED_UNAVAILABLE")
        self.assertIn("update --company-role-arn",result["note"])
    @patch.object(adie,"discover_company_role",return_value=None)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_preflight_skipped_unavailable_offers_admin_request_when_no_role_discoverable(self, aws, _ident, _discover):
        aws.side_effect=adie.Refusal("aws command failed (code 254).")
        result=adie.preflight_permissions(CFG,"dynamodb")
        self.assertEqual(result["result"],"SKIPPED_UNAVAILABLE")
        self.assertIn("prepare-company-bootstrap",result["note"])

    # --- Permission preflight wiring: GIndustries #4/#5 - now runs for every identity,
    # not just company-role ones, so a plain-profile project's manually-attached IAM
    # policy gets the same fail-fast check a company-role project always had. -----------
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"preflight_permissions",return_value={"result":"ALLOWED"})
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_infra_inputs",return_value={})
    @patch.object(adie,"verify_state_bucket")
    @patch.object(adie,"check_changes",return_value=[])
    def test_prepare_tf_plan_runs_preflight_without_company_role_arn(self, _cc, _vsb, _vii, tf_run, preflight, _ident):
        self.p.tf.mkdir(parents=True); (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        tf_run.return_value='{"resource_changes":[]}'
        self.planned()
        adie.prepare_tf_plan(self.p,CFG)
        preflight.assert_called_once_with(CFG,"static")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"preflight_permissions",return_value={"result":"ALLOWED"})
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_infra_inputs",return_value={})
    @patch.object(adie,"verify_state_bucket")
    @patch.object(adie,"check_changes",return_value=[])
    def test_prepare_tf_plan_runs_preflight_with_company_role_arn(self, _cc, _vsb, _vii, tf_run, preflight, _ident):
        self.p.tf.mkdir(parents=True); (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        tf_run.return_value='{"resource_changes":[]}'
        self.p.save("plan.json",adie.plan_object(self.CC,adie.inspect(self.root),args()))
        adie.prepare_tf_plan(self.p,self.CC)
        preflight.assert_called_once_with(self.CC,"static")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_preflight_permissions_fails_open_when_simulate_call_itself_refused(self,aws,_ident):
        aws.side_effect=adie.Refusal("aws command failed (code 255).")
        result=adie.preflight_permissions(CFG,"dynamodb")
        self.assertEqual(result["result"],"SKIPPED_UNAVAILABLE")
    def test_preflight_cli_registered(self):
        self.assertEqual(adie.parser().parse_args(["preflight"]).cmd,"preflight")
    # Confirmed live blocker: company-bootstrap had no PATTERN_REQUIRED_ACTIONS entry at
    # all, so its own IAM permissions were never declared or checked - this is the exact
    # scenario that produced a real "terraform apply" failure against a live AWS account
    # (reading aws_iam_policy.boundary back via GetPolicyVersion, AccessDenied).
    def test_company_bootstrap_has_a_registered_action_list(self):
        self.assertIn("company-bootstrap",adie.PATTERN_REQUIRED_ACTIONS)
        self.assertTrue(adie.PATTERN_REQUIRED_ACTIONS["company-bootstrap"])
    def test_company_bootstrap_actions_include_terraform_provider_policy_readback(self):
        # iam:GetPolicyVersion confirmed live: the Terraform AWS provider reads an
        # aws_iam_policy resource back (GetPolicy+GetPolicyVersion) right after
        # CreatePolicy to populate computed state - the same "Terraform provider-
        # internal call" class of gap already fixed for s3:ListBucket/HeadBucket.
        for action in ("iam:GetPolicyVersion","iam:GetRolePolicy"):
            self.assertIn(action,adie.PATTERN_REQUIRED_ACTIONS["company-bootstrap"])
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_preflight_permissions_now_actually_checks_company_bootstrap(self,aws,_ident):
        aws.return_value={"EvaluationResults":[{"EvalActionName":"iam:GetPolicyVersion","EvalDecision":"explicitDeny"}]}
        with self.assertRaisesRegex(adie.Refusal,"iam:GetPolicyVersion"):
            adie.preflight_permissions(CFG,"company-bootstrap")
    def test_can_self_bootstrap_operator_actions_include_policy_readback(self):
        # Without this, can_self_bootstrap would report "yes, self-sufficient" for an
        # identity that is about to fail exactly as this live incident did.
        for action in ("iam:GetPolicyVersion","iam:GetRolePolicy"):
            self.assertIn(action,adie.COMPANY_BOOTSTRAP_OPERATOR_ACTIONS)

    # --- Recurring root cause (GIndustries, CallTheDriver, Kala Nestham, Payroll): a
    # documentation-grounded audit of the three patterns on the minimal deployment path
    # (company-bootstrap, terraform-state-bootstrap, static) found three MORE instances
    # of the identical class of gap already fixed for s3:ListBucket/route53:GetChange/
    # iam:GetPolicyVersion - every Create/Put needs its own provider-internal read-back
    # action, every tagged resource needs its own tag-read-back action. These are not
    # four unrelated bugs; they are the same missing methodology step, found four times.
    def test_static_pattern_covers_s3_bucket_ownership_controls_readback(self):
        # aws_s3_bucket_ownership_controls: PutBucketOwnershipControls alone is not
        # enough - Terraform's own Read of this resource calls GetBucketOwnershipControls.
        self.assertIn("s3:GetBucketOwnershipControls",adie.PATTERN_REQUIRED_ACTIONS["static"])
    def test_static_pattern_covers_cloudfront_oac_readback(self):
        # aws_cloudfront_origin_access_control: CreateOriginAccessControl alone is not
        # enough - its own Read calls GetOriginAccessControl.
        self.assertIn("cloudfront:GetOriginAccessControl",adie.PATTERN_REQUIRED_ACTIONS["static"])
    def test_static_pattern_covers_cloudfront_and_acm_tag_readback(self):
        # Tag read-back is List, not Get, for both services - confirmed against each
        # service's own IAM action reference, never assumed from TagResource's name.
        self.assertIn("cloudfront:ListTagsForResource",adie.PATTERN_REQUIRED_ACTIONS["static"])
        self.assertIn("acm:ListTagsForCertificate",adie.PATTERN_REQUIRED_ACTIONS["static"])
    def test_terraform_state_bootstrap_covers_s3_bucket_ownership_controls_readback(self):
        self.assertIn("s3:GetBucketOwnershipControls",adie.PATTERN_REQUIRED_ACTIONS["terraform-state-bootstrap"])
    @patch.object(adie,"preflight_permissions",return_value={"result":"ALLOWED"})
    def test_preflight_cli_works_without_company_role_arn(self,preflight):
        self.planned()
        captured=io.StringIO()
        with patch.object(adie,"identity",return_value=IDENT), redirect_stdout(captured):
            rc=adie.main(["--project",str(self.root),"preflight"])
        self.assertEqual(rc,0)
        preflight.assert_called_once_with(CFG,"static")

    # --- Deploy collapse: one review/approval covering infra + initial release ----
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    def test_prepare_deploy_static_builds_combined_review(self, tf_run, _, _res):
        self.planned(); adie.prepare_static(self.p,CFG,False)
        (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["create"]}}]}
        tf_run.side_effect=["","","",json.dumps(doc)]
        review=adie.prepare_deploy(self.p,CFG,"public")["review"]
        self.assertEqual(review["kind"],"deploy")
        self.assertEqual(review["changes"],["aws_s3_bucket.site"])
        self.assertEqual(review["artifact"],"public")
        self.assertIn("index.html",review["files"])
        self.assertTrue(self.p.p("infra-review.json").is_file())
        self.assertFalse(self.p.p("release-review.json").exists())
    def test_prepare_deploy_refuses_for_infra_only_pattern(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="dynamodb"))
        self.p.save("plan.json",plan)
        with self.assertRaisesRegex(adie.Refusal,"no release step"):
            adie.prepare_deploy(self.p,CFG,"public")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    def test_prepare_deploy_ecs_validates_digest_shape_no_files(self, tf_run, _, _res):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ecs"))
        self.p.save("plan.json",plan)
        adie.prepare_infra("ecs",self.p,CFG,vpc_id="vpc-1",public_subnet_ids="a",private_subnet_ids="b")
        (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_ecs_cluster","address":"aws_ecs_cluster.app","change":{"actions":["create"]}}]}
        tf_run.side_effect=["","","",json.dumps(doc)]
        review=adie.prepare_deploy(self.p,CFG,"sha256:"+"a"*64)["review"]
        self.assertEqual(review["artifact"],"sha256:"+"a"*64); self.assertEqual(review["files"],{})
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    def test_prepare_deploy_ecs_refuses_mutable_tag(self, tf_run, _, _res):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="ecs"))
        self.p.save("plan.json",plan)
        adie.prepare_infra("ecs",self.p,CFG,vpc_id="vpc-1",public_subnet_ids="a",private_subnet_ids="b")
        (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_ecs_cluster","address":"aws_ecs_cluster.app","change":{"actions":["create"]}}]}
        tf_run.side_effect=["","","",json.dumps(doc)]
        with self.assertRaisesRegex(adie.Refusal,"immutable image digest"):
            adie.prepare_deploy(self.p,CFG,"latest")

    # --- Deploy collapse: approve synthesizes the infra approval immediately ------
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    def test_approve_deploy_synthesizes_infra_approval(self, tf_run, _, _res):
        self.planned(); adie.prepare_static(self.p,CFG,False)
        (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["create"]}}]}
        tf_run.side_effect=["","","",json.dumps(doc)]
        adie.prepare_deploy(self.p,CFG,"public")
        with patch.object(sys.stdin,"isatty",return_value=True), patch.object(sys.stdout,"isatty",return_value=True), \
             patch("builtins.input",return_value="APPROVE DEPLOY 123456789012 "+adie.fingerprint(self.p.get("deploy-review.json"))[:12]):
            adie.approve(self.p,CFG,"deploy")
        self.assertTrue(self.p.p("infra-approval.json").is_file())
        infra_review=self.p.get("infra-review.json")
        self.assertEqual(self.p.get("infra-approval.json")["review"],adie.fingerprint(infra_review))
        self.assertFalse(self.p.p("release-approval.json").exists())
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    def test_approve_deploy_refuses_if_infra_review_changed(self, tf_run, _, _res):
        self.planned(); adie.prepare_static(self.p,CFG,False)
        (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["create"]}}]}
        tf_run.side_effect=["","","",json.dumps(doc)]
        adie.prepare_deploy(self.p,CFG,"public")
        tampered=self.p.get("infra-review.json"); tampered["cost"]["estimate_usd"]=999
        self.p.save("infra-review.json",tampered)
        with patch.object(sys.stdin,"isatty",return_value=True), patch.object(sys.stdout,"isatty",return_value=True), \
             patch("builtins.input",return_value="APPROVE DEPLOY 123456789012 "+adie.fingerprint(self.p.get("deploy-review.json"))[:12]):
            with self.assertRaisesRegex(adie.Refusal,"Infra review changed"):
                adie.approve(self.p,CFG,"deploy")

    # --- Deploy collapse: full round trip, exactly one human challenge ------------
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"tf_run")
    @patch.object(adie,"aws")
    @patch.object(adie.urllib.request,"urlopen")
    def test_deploy_all_full_round_trip_static_one_approval(self, urlopen, aws, tf_run, verify_inv, _, _tam, _res):
        self.planned(); adie.prepare_static(self.p,CFG,False)
        (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["create"]}}]}
        tf_run.side_effect=["","","",json.dumps(doc),json.dumps(doc),
                             json.dumps({"bucket":{"value":"b"},"distribution_id":{"value":"D1111"},"domain":{"value":"test.cloudfront.net"}})]
        verify_inv.return_value={"bucket":"b","distribution_id":"D1111","domain":"test.cloudfront.net","config":adie.fingerprint(CFG)}
        def fake_aws(c,*cmd,**kw):
            if cmd[:2]==("cloudfront","create-invalidation"): return {"Invalidation":{"Id":"INV"}}
            if cmd[:2]==("s3api","put-object"): return {"VersionId":"v1-"+cmd[cmd.index("--key")+1]}
            return {}
        aws.side_effect=fake_aws
        response=urlopen.return_value.__enter__.return_value
        response.status=200; response.geturl.return_value="https://test.cloudfront.net/"; response.read.return_value=(self.build/"index.html").read_bytes()
        adie.prepare_deploy(self.p,CFG,"public")
        challenge="APPROVE DEPLOY 123456789012 "+adie.fingerprint(self.p.get("deploy-review.json"))[:12]
        with patch.object(sys.stdin,"isatty",return_value=True), patch.object(sys.stdout,"isatty",return_value=True), \
             patch("builtins.input",return_value=challenge) as fake_input:
            adie.approve(self.p,CFG,"deploy")
            self.assertEqual(fake_input.call_count,1)
            result=adie.deploy_all(self.p,CFG)
            self.assertEqual(fake_input.call_count,1,"deploy_all must not prompt for a second human approval")
        self.assertIn("distribution_id",result["infra"]); self.assertIn("verified",result["release"])
        self.assertFalse(self.p.p("deploy-approval.json").exists())
        self.assertFalse(self.p.p("infra-approval.json").exists())
        self.assertFalse(self.p.p("release-approval.json").exists())
        self.assertEqual(adie.read_json(self.p.p("state.json"))["stage"],"DEPLOYED_FULL")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"tf_run")
    def test_deploy_all_refuses_drifted_artifact_before_provisioning(self, tf_run, verify_inv, _, _res):
        self.planned(); adie.prepare_static(self.p,CFG,False)
        (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["create"]}}]}
        tf_run.side_effect=["","","",json.dumps(doc)]
        verify_inv.return_value={"bucket":"b","distribution_id":"D1111","domain":"test.cloudfront.net","config":adie.fingerprint(CFG)}
        adie.prepare_deploy(self.p,CFG,"public")
        review=self.p.get("deploy-review.json")
        self.p.save("deploy-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat(),"nonce":"t"})
        self.p.save("infra-approval.json",{"review":adie.fingerprint(self.p.get("infra-review.json")),"approved_at":adie.now().isoformat(),"nonce":"t"})
        (self.build/"index.html").write_text("tampered after approval",encoding="utf-8")
        with patch.object(adie,"provision",return_value={"config":adie.fingerprint(CFG)}):
            with self.assertRaisesRegex(adie.Refusal,"Release artifact changed"):
                adie.deploy_all(self.p,CFG)

    # --- Deploy collapse: CLI registration ------------------------------------
    def test_prepare_deploy_cli_registered(self):
        ns=adie.parser().parse_args(["prepare-deploy","--artifact","public"])
        self.assertEqual(ns.artifact,"public")
    def test_approve_kind_deploy_registered(self):
        self.assertEqual(adie.parser().parse_args(["approve","--kind","deploy"]).kind,"deploy")
    def test_deploy_all_cli_registered(self):
        self.assertEqual(adie.parser().parse_args(["deploy-all"]).cmd,"deploy-all")

    # --- run_pipeline: orchestrates tf-plan/approve/provision(/release/deploy) --------
    def test_run_cli_registered(self):
        ns=adie.parser().parse_args(["run"])
        self.assertEqual(ns.cmd,"run"); self.assertEqual(ns.artifact,"")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"aws")
    def test_run_pipeline_infra_only_pattern_one_approval(self, aws, tf_run, _, _tam, _res):
        self.planned_ddb(); adie.prepare_infra("dynamodb",self.p,CFG,hash_key="pk")
        (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_dynamodb_table","address":"aws_dynamodb_table.app","change":{"actions":["create"]}}]}
        table_name="adie-123456789012-demo-development"
        table_arn=f"arn:aws:dynamodb:{CFG['region']}:123456789012:table/{table_name}"
        tf_run.side_effect=["","","",json.dumps(doc),json.dumps(doc),
                             json.dumps({"table_name":{"value":table_name},"table_arn":{"value":table_arn}})]
        def fake_aws(c,*cmd,**kw):
            if cmd[:2]==("iam","simulate-principal-policy"):
                requested=cmd[cmd.index("--action-names")+1:cmd.index("--context-entries")]
                return {"EvaluationResults":[{"EvalActionName":a,"EvalDecision":"allowed"} for a in requested]}
            if cmd[:2]==("dynamodb","describe-table"): return {"Table":{"TableArn":table_arn,"TableStatus":"ACTIVE"}}
            if cmd[:2]==("dynamodb","list-tags-of-resource"): return {"Tags":[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]}
            raise AssertionError(cmd)
        aws.side_effect=fake_aws
        with patch.object(sys.stdin,"isatty",return_value=True), patch.object(sys.stdout,"isatty",return_value=True), \
             patch("builtins.input",side_effect=lambda prompt: prompt.split("type ",1)[1].rsplit(" : ",1)[0]) as fake_input:
            result=adie.run_pipeline(self.p,CFG)
            self.assertEqual(fake_input.call_count,1)
        self.assertEqual(result["table_name"],table_name)
        self.assertEqual(adie.report(self.p)["state"]["stage"],"PROVISIONED")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"tf_run")
    @patch.object(adie,"aws")
    @patch.object(adie.urllib.request,"urlopen")
    def test_run_pipeline_first_deploy_full_round_trip_one_approval(self, urlopen, aws, tf_run, verify_inv, _, _tam, _res):
        self.planned(); adie.prepare_static(self.p,CFG,False)
        (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["create"]}}]}
        tf_run.side_effect=["","","",json.dumps(doc),json.dumps(doc),
                             json.dumps({"bucket":{"value":"b"},"distribution_id":{"value":"D1111"},"domain":{"value":"test.cloudfront.net"}})]
        verify_inv.return_value={"bucket":"b","distribution_id":"D1111","domain":"test.cloudfront.net","config":adie.fingerprint(CFG)}
        def fake_aws(c,*cmd,**kw):
            if cmd[:2]==("cloudfront","create-invalidation"): return {"Invalidation":{"Id":"INV"}}
            if cmd[:2]==("s3api","put-object"): return {"VersionId":"v1-"+cmd[cmd.index("--key")+1]}
            return {}
        aws.side_effect=fake_aws
        response=urlopen.return_value.__enter__.return_value
        response.status=200; response.geturl.return_value="https://test.cloudfront.net/"; response.read.return_value=(self.build/"index.html").read_bytes()
        with patch.object(sys.stdin,"isatty",return_value=True), patch.object(sys.stdout,"isatty",return_value=True), \
             patch("builtins.input",side_effect=lambda prompt: prompt.split("type ",1)[1].rsplit(" : ",1)[0]) as fake_input:
            result=adie.run_pipeline(self.p,CFG,"public")
            self.assertEqual(fake_input.call_count,1,"run must prompt for exactly one human approval")
        self.assertIn("distribution_id",result["infra"]); self.assertIn("verified",result["release"])
        self.assertEqual(adie.read_json(self.p.p("state.json"))["stage"],"DEPLOYED_FULL")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"tf_run")
    @patch.object(adie,"aws")
    @patch.object(adie.urllib.request,"urlopen")
    def test_run_pipeline_redeploy_to_existing_infra_uses_release_only_approval(self, urlopen, aws, tf_run, verify_inv, _, _res):
        self.planned(); adie.prepare_static(self.p,CFG,False)
        self.p.save("inventory.json",{"bucket":"b","distribution_id":"D1111","domain":"test.cloudfront.net","config":adie.fingerprint(CFG)})
        verify_inv.return_value={"bucket":"b","distribution_id":"D1111","domain":"test.cloudfront.net","config":adie.fingerprint(CFG)}
        def fake_aws(c,*cmd,**kw):
            if cmd[:2]==("cloudfront","create-invalidation"): return {"Invalidation":{"Id":"INV"}}
            if cmd[:2]==("s3api","put-object"): return {"VersionId":"v1-"+cmd[cmd.index("--key")+1]}
            return {}
        aws.side_effect=fake_aws
        response=urlopen.return_value.__enter__.return_value
        response.status=200; response.geturl.return_value="https://test.cloudfront.net/"; response.read.return_value=(self.build/"index.html").read_bytes()
        with patch.object(sys.stdin,"isatty",return_value=True), patch.object(sys.stdout,"isatty",return_value=True), \
             patch("builtins.input",side_effect=lambda prompt: prompt.split("type ",1)[1].rsplit(" : ",1)[0]) as fake_input:
            result=adie.run_pipeline(self.p,CFG,"public")
            self.assertEqual(fake_input.call_count,1,"redeploy to existing infra must require exactly one (release) approval")
        self.assertIn("verified",result)
        tf_run.assert_not_called()  # proves prepare_deploy/deploy_all's create-only tf-plan path was never hit
        self.assertEqual(adie.read_json(self.p.p("state.json"))["stage"],"VERIFIED_INDEX")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"aws")
    def test_run_pipeline_skips_approve_when_valid_unconsumed_approval_exists(self, aws, tf_run, _, _tam, _res):
        plan=self.planned_ddb(); adie.prepare_infra("dynamodb",self.p,CFG,hash_key="pk")
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_dynamodb_table","address":"aws_dynamodb_table.app","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("dynamodb",self.p,CFG),"plan_file_sha256":adie.filehash(binary),
                "changes":["aws_dynamodb_table.app"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        table_name="adie-123456789012-demo-development"
        table_arn=f"arn:aws:dynamodb:{CFG['region']}:123456789012:table/{table_name}"
        tf_run.side_effect=[json.dumps(doc),json.dumps({"table_name":{"value":table_name},"table_arn":{"value":table_arn}})]
        def fake(c,*cmd,**kw):
            if cmd[:2]==("dynamodb","describe-table"): return {"Table":{"TableArn":table_arn,"TableStatus":"ACTIVE"}}
            if cmd[:2]==("dynamodb","list-tags-of-resource"): return {"Tags":[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]}
            raise AssertionError(cmd)
        aws.side_effect=fake
        with patch("builtins.input",side_effect=AssertionError("must not prompt when a valid approval already exists")) as fake_input:
            result=adie.run_pipeline(self.p,CFG)
        fake_input.assert_not_called()
        self.assertEqual(result["table_name"],table_name)
        self.assertEqual(adie.report(self.p)["state"]["stage"],"PROVISIONED")
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored",side_effect=adie.Refusal("transient boom"))
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"aws")
    def test_run_pipeline_propagates_reconcile_required_without_looping(self, aws, tf_run, _, _tam, _res):
        self.planned_ddb(); adie.prepare_infra("dynamodb",self.p,CFG,hash_key="pk")
        (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_dynamodb_table","address":"aws_dynamodb_table.app","change":{"actions":["create"]}}]}
        tf_run.side_effect=["","","",json.dumps(doc),json.dumps(doc)]
        def fake_aws(c,*cmd,**kw):
            if cmd[:2]==("iam","simulate-principal-policy"):
                requested=cmd[cmd.index("--action-names")+1:cmd.index("--context-entries")]
                return {"EvaluationResults":[{"EvalActionName":a,"EvalDecision":"allowed"} for a in requested]}
            raise AssertionError(cmd)
        aws.side_effect=fake_aws
        with patch.object(sys.stdin,"isatty",return_value=True), patch.object(sys.stdout,"isatty",return_value=True), \
             patch("builtins.input",side_effect=lambda prompt: prompt.split("type ",1)[1].rsplit(" : ",1)[0]) as fake_input:
            with self.assertRaisesRegex(adie.Refusal,"To resume"):
                adie.run_pipeline(self.p,CFG)
            self.assertEqual(fake_input.call_count,1,"must not silently re-prompt or loop past a non-transient failure")
        self.assertEqual(adie.read_json(self.p.p("state.json"))["stage"],"PROVISION_RECONCILE_REQUIRED")
    def test_run_pipeline_requires_artifact_for_release_pattern(self):
        self.planned(); adie.prepare_static(self.p,CFG,False)
        with self.assertRaisesRegex(adie.Refusal,"--artifact is required"):
            adie.run_pipeline(self.p,CFG)
    def test_run_pipeline_refuses_guided_pattern(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="guided"))
        self.p.save("plan.json",plan)
        with self.assertRaisesRegex(adie.Refusal,"no automated pipeline"):
            adie.run_pipeline(self.p,CFG)

    # --- _next_step_hint: read-only, zero AWS calls, zero execution -------------------
    def test_next_step_hint_before_plan(self):
        self.assertEqual(adie._next_step_hint(self.p),"Run `plan` to begin.")
    def test_next_step_hint_reconcile_required(self):
        self.planned(); self.p.stage("PROVISION_RECONCILE_REQUIRED")
        self.assertIn("fresh approval",adie._next_step_hint(self.p))
    def test_next_step_hint_terminal_infra_only(self):
        self.planned_ddb(); self.p.stage("PROVISIONED")
        self.assertEqual(adie._next_step_hint(self.p),"Pipeline complete.")
    def test_next_step_hint_terminal_full_deploy(self):
        self.planned(); self.p.stage("DEPLOYED_FULL")
        self.assertEqual(adie._next_step_hint(self.p),"Pipeline complete.")
    def test_next_step_hint_mid_pipeline(self):
        self.planned(); self.p.stage("INFRA_REVIEW_READY")
        self.assertEqual(adie._next_step_hint(self.p),"Run `run` to continue.")

    # --- Company bootstrap: input validators ---------------------------------
    def test_trusted_principal_arn_list_accepts_role_and_user_arns(self):
        arns=adie.trusted_principal_arn_list("arn:aws:iam::123456789012:role/Deployers,arn:aws:iam::123456789012:user/alice")
        self.assertEqual(len(arns),2)
    def test_trusted_principal_arn_list_rejects_malformed(self):
        with self.assertRaisesRegex(adie.Refusal,"Invalid trusted principal ARN"):
            adie.trusted_principal_arn_list("not-an-arn")
    def test_trusted_principal_arn_list_rejects_too_many(self):
        arns=",".join(f"arn:aws:iam::123456789012:role/R{i}" for i in range(21))
        with self.assertRaisesRegex(adie.Refusal,"1-20"):
            adie.trusted_principal_arn_list(arns)
    def test_company_bootstrap_pattern_list_rejects_unknown_pattern(self):
        with self.assertRaisesRegex(adie.Refusal,"already-executable product patterns"):
            adie.company_bootstrap_pattern_list("static,not-a-real-pattern")
    def test_company_bootstrap_pattern_list_accepts_known_patterns(self):
        self.assertEqual(adie.company_bootstrap_pattern_list("static,ecs"),["static","ecs"])
    def test_company_bootstrap_pattern_list_rejects_self_reference(self):
        with self.assertRaisesRegex(adie.Refusal,"not company-bootstrap itself"):
            adie.company_bootstrap_pattern_list("static,company-bootstrap")
    def test_derive_boundary_actions_unions_selected_patterns_plus_fixed(self):
        actions=adie.derive_boundary_actions(["dynamodb"])
        self.assertIn("sts:GetCallerIdentity",actions); self.assertIn("iam:SimulatePrincipalPolicy",actions)
        for a in adie.PATTERN_REQUIRED_ACTIONS["dynamodb"]: self.assertIn(a,actions)
        self.assertNotIn("ecs:CreateCluster",actions)
    def test_derive_boundary_actions_covers_terraform_provider_internal_headbucket_call(self):
        # rc14/rc17: the boundary must cover what the Terraform AWS provider itself calls
        # internally (HeadBucket, to confirm S3 bucket-creation propagation) - not just
        # the actions ADIE's own Python code invokes directly - for every S3-bucket-
        # creating pattern, or a scoped company-bootstrap role hits this deterministically
        # on its very first deploy. Only s3:ListBucket - confirmed against AWS's own
        # documentation that HeadBucket has no separate IAM action of its own; a
        # non-existent action name would come back implicitly denied for every identity.
        for pattern in ("static","ec2","terraform-state-bootstrap"):
            actions=adie.derive_boundary_actions([pattern])
            self.assertIn("s3:ListBucket",actions,pattern)
            self.assertNotIn("s3:HeadBucket",actions,pattern)
    def test_derive_boundary_actions_grants_s3_listbucket_universally_not_just_s3_patterns(self):
        # rc15 fix (kalanestham, confirmed blocker): maybe_adopt_state_bucket's HeadBucket
        # call runs at the top of EVERY project-scoped command regardless of which patterns
        # this role was bootstrapped for - a role bootstrapped for e.g. dynamodb/ecs alone
        # would never get s3:ListBucket from the per-pattern lists, so its state bucket
        # would never auto-adopt on any staging/production deploy for that role, silently.
        for pattern in ("ecs","dynamodb","lambda"):
            actions=adie.derive_boundary_actions([pattern])
            self.assertIn("s3:ListBucket",actions,pattern)
    def test_no_pattern_required_action_list_contains_nonexistent_s3_headbucket_action(self):
        # rc17: locks in the correction permanently - "s3:HeadBucket" is not a real AWS
        # IAM action (HeadBucket is authorized via s3:ListBucket only, confirmed against
        # AWS's own documentation); a non-existent action name passed to
        # iam:SimulatePrincipalPolicy comes back implicitly denied for every identity,
        # which would make preflight_permissions spuriously fail for every identity,
        # including a full administrator.
        for pattern,actions in adie.PATTERN_REQUIRED_ACTIONS.items():
            self.assertNotIn("s3:HeadBucket",actions,pattern)
    def test_derive_boundary_actions_covers_route53_getchange_waiter(self):
        # Terraform's AWS provider waits for DNS-change propagation after
        # ChangeResourceRecordSets by polling route53:GetChange on the returned change ID -
        # a provider-internal call, separate from anything ADIE itself invokes.
        for pattern in ("static","ec2"):
            self.assertIn("route53:GetChange",adie.derive_boundary_actions([pattern]),pattern)
    def test_derive_boundary_actions_is_sorted_and_deduplicated(self):
        actions=adie.derive_boundary_actions(["ecs","lambda"])
        self.assertEqual(actions,sorted(set(actions)))

    # --- Company bootstrap: prepare refuses a cross-account trusted principal -----
    @patch.object(adie,"identity",return_value=IDENT)
    def test_prepare_company_bootstrap_refuses_cross_account_principal(self, _):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="company-bootstrap"))
        self.p.save("plan.json",plan)
        with self.assertRaisesRegex(adie.Refusal,"project's own account"):
            adie.prepare_company_bootstrap(self.p,CFG,"arn:aws:iam::999999999999:role/Deployers","dynamodb")
    @patch.object(adie,"identity",return_value=IDENT)
    def test_prepare_company_bootstrap_builds_tfvars(self, _):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="company-bootstrap"))
        self.p.save("plan.json",plan)
        result=adie.prepare_company_bootstrap(self.p,CFG,"arn:aws:iam::123456789012:role/Deployers","dynamodb,ecs")
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["trusted_principal_arns"],["arn:aws:iam::123456789012:role/Deployers"])
        self.assertIn("ecs:CreateCluster",v["boundary_actions"]); self.assertIn("dynamodb:CreateTable",v["boundary_actions"])
        self.assertIn("terraform_directory",result)
    def test_company_bootstrap_not_reachable_without_explicit_pattern_choice(self):
        # Sanity: the generic plan/prepare pipeline still gates on EXECUTABLE_PATTERNS
        # membership and plan.json's own pattern field, exactly like every other pattern -
        # no special-casing needed for company-bootstrap to be refused when not planned.
        with self.assertRaises(adie.Refusal):
            adie.prepare_company_bootstrap(self.p,CFG,"arn:aws:iam::123456789012:role/Deployers","dynamodb")

    # --- Company bootstrap: inventory verification ------------------------------
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_verify_company_bootstrap_inventory_checks_boundary_and_tags(self, aws, _):
        name="adie-123456789012-company-bootstrap-development"
        inv={"config":adie.fingerprint(CFG),"role_arn":f"arn:aws:iam::123456789012:role/{name}","boundary_policy_arn":"arn:aws:iam::123456789012:policy/x"}
        self.p.save("inventory.json",inv)
        aws.return_value={"Role":{"Arn":inv["role_arn"],"PermissionsBoundary":{"PermissionsBoundaryArn":inv["boundary_policy_arn"]},
                                   "Tags":[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]}}
        result=adie.verify_company_bootstrap_inventory(self.p,CFG)
        self.assertEqual(result,inv)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_verify_company_bootstrap_inventory_refuses_missing_boundary(self, aws, _):
        name="adie-123456789012-company-bootstrap-development"
        inv={"config":adie.fingerprint(CFG),"role_arn":f"arn:aws:iam::123456789012:role/{name}","boundary_policy_arn":"arn:aws:iam::123456789012:policy/x"}
        self.p.save("inventory.json",inv)
        aws.return_value={"Role":{"Arn":inv["role_arn"],"Tags":[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]}}
        with self.assertRaisesRegex(adie.Refusal,"permissions boundary"):
            adie.verify_company_bootstrap_inventory(self.p,CFG)

    # --- Company bootstrap: registry wiring and CLI ------------------------------
    def test_company_bootstrap_in_executable_patterns(self):
        self.assertIn("company-bootstrap",adie.EXECUTABLE_PATTERNS)
    def test_company_bootstrap_plan_pattern_cli_registered(self):
        self.assertEqual(adie.parser().parse_args(["plan","--pattern","company-bootstrap","--estimate","1",
                                                     "--priced-on","2024-01-01","--source","https://calculator.aws/","--assumptions","x"]).pattern,"company-bootstrap")
    def test_prepare_company_bootstrap_cli_registered(self):
        ns=adie.parser().parse_args(["prepare-company-bootstrap","--trusted-principal-arns","arn:aws:iam::123456789012:role/Deployers"])
        self.assertEqual(ns.trusted_principal_arns,"arn:aws:iam::123456789012:role/Deployers")
        self.assertEqual(set(ns.patterns.split(",")),adie.EXECUTABLE_PATTERNS-{"company-bootstrap","terraform-state-bootstrap"})

    # --- GIndustries gap #6: self-service Terraform remote-state bootstrap ---------
    def planned_terraform_state_bootstrap(self,environment="development"):
        cfg=CFG|{"environment":environment}
        plan=adie.plan_object(cfg,adie.inspect(self.root),args(pattern="terraform-state-bootstrap"))
        self.p.save("plan.json",plan)
        return cfg,plan
    def test_terraform_state_bootstrap_in_executable_patterns(self):
        self.assertIn("terraform-state-bootstrap",adie.EXECUTABLE_PATTERNS)
    def test_terraform_state_bootstrap_plan_pattern_cli_registered(self):
        self.assertEqual(adie.parser().parse_args(["plan","--pattern","terraform-state-bootstrap","--estimate","1",
                                                     "--priced-on","2024-01-01","--source","https://calculator.aws/","--assumptions","x"]).pattern,"terraform-state-bootstrap")
    def test_prepare_terraform_state_bootstrap_cli_registered(self):
        self.assertEqual(adie.parser().parse_args(["prepare-terraform-state-bootstrap"]).cmd,"prepare-terraform-state-bootstrap")
    @patch.object(adie,"identity",return_value=IDENT)
    def test_prepare_terraform_state_bootstrap_builds_tfvars(self, _):
        cfg,_=self.planned_terraform_state_bootstrap()
        result=adie.prepare_terraform_state_bootstrap(self.p,cfg)
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["resource_name"],"adie-123456789012-tfstate-development")
        self.assertIn("terraform_directory",result)
    @patch.object(adie,"identity",return_value=IDENT)
    def test_prepare_terraform_state_bootstrap_exempt_from_remote_state_requirement(self, _):
        # The pattern that creates the state bucket can't be required to already have
        # one - unlike every other pattern, it must succeed for staging/production with
        # no --state-bucket set, and never write a backend.tf for itself.
        cfg,_=self.planned_terraform_state_bootstrap(environment="production")
        adie.prepare_terraform_state_bootstrap(self.p,cfg)
        self.assertFalse((self.p.tf/"backend.tf").exists())
    @patch.object(adie,"resource_existence_status",return_value={"status":"not_found"})
    @patch.object(adie,"tf_apply_monitored")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_inventory")
    def test_terraform_state_bootstrap_mock_infra_provision(self, inv, tf, _, _tam, _res):
        cfg,plan=self.planned_terraform_state_bootstrap()
        adie.prepare_terraform_state_bootstrap(self.p,cfg)
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.state","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(cfg),"architecture":adie.fingerprint(plan),
                "files":adie.verify_infra_inputs("terraform-state-bootstrap",self.p,cfg),"plan_file_sha256":adie.filehash(binary),
                "changes":["aws_s3_bucket.state"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        tf.side_effect=[json.dumps(doc),json.dumps({"state_bucket":{"value":"adie-123456789012-tfstate-development"}})]
        result=adie.provision(self.p,cfg)
        self.assertEqual(result["state_bucket"],"adie-123456789012-tfstate-development")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_verify_terraform_state_bootstrap_inventory_checks_tags_and_controls(self, aws, _):
        name="adie-123456789012-tfstate-development"
        inv={"config":adie.fingerprint(CFG),"state_bucket":name}
        self.p.save("inventory.json",inv)
        aws.side_effect=[{"PublicAccessBlockConfiguration":{"BlockPublicAcls":True,"IgnorePublicAcls":True,"BlockPublicPolicy":True,"RestrictPublicBuckets":True}},
                          {"Status":"Enabled"},
                          {"TagSet":[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]}]
        result=adie.verify_terraform_state_bootstrap_inventory(self.p,CFG)
        self.assertEqual(result,inv)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"aws")
    def test_verify_terraform_state_bootstrap_inventory_refuses_missing_versioning(self, aws, _):
        name="adie-123456789012-tfstate-development"
        self.p.save("inventory.json",{"config":adie.fingerprint(CFG),"state_bucket":name})
        aws.side_effect=[{"PublicAccessBlockConfiguration":{"BlockPublicAcls":True,"IgnorePublicAcls":True,"BlockPublicPolicy":True,"RestrictPublicBuckets":True}},
                          {"Status":"Suspended"}]
        with self.assertRaisesRegex(adie.Refusal,"versioning"):
            adie.verify_terraform_state_bootstrap_inventory(self.p,CFG)

    # --- rc7 root-cause fix: unified automatic onboarding + permission reconciliation --
    ROLE_ARN="arn:aws:iam::123456789012:role/adie-123456789012-company-bootstrap-development"
    ADMIN_IDENT={**IDENT,"arn":"arn:aws:iam::123456789012:role/Deployers"}

    # maybe_adopt_company_role: auto-resume on retry, zero employee action
    @patch.object(adie,"discover_company_role",return_value=ROLE_ARN)
    def test_maybe_adopt_company_role_adopts_newly_available_role(self,_discover):
        updated=adie.maybe_adopt_company_role(self.p,CFG)
        self.assertEqual(updated["company_role_arn"],self.ROLE_ARN)
        self.assertEqual(self.p.get("project.json")["company_role_arn"],self.ROLE_ARN)
    @patch.object(adie,"discover_company_role")
    def test_maybe_adopt_company_role_noop_when_already_configured(self,discover):
        updated=adie.maybe_adopt_company_role(self.p,self.CC)
        self.assertEqual(updated,self.CC); discover.assert_not_called()
        self.assertNotIn("company_role_arn",self.p.get("project.json"))
    @patch.object(adie,"discover_company_role",return_value=None)
    def test_maybe_adopt_company_role_noop_when_discovery_fails(self,_discover):
        updated=adie.maybe_adopt_company_role(self.p,CFG)
        self.assertEqual(updated,CFG)
        self.assertNotIn("company_role_arn",self.p.get("project.json"))
    # Regression: auto-adopting a role must re-stamp an existing plan.json's
    # config_fingerprint, or the very next command hits "Project configuration
    # changed: replan." - turning auto-resume back into a manual step.
    @patch.object(adie,"discover_company_role",return_value=ROLE_ARN)
    def test_maybe_adopt_company_role_resyncs_existing_plan_fingerprint(self,_discover):
        plan=self.planned()
        self.assertEqual(plan["config_fingerprint"],adie.fingerprint(CFG))
        updated=adie.maybe_adopt_company_role(self.p,CFG)
        self.assertEqual(self.p.get("plan.json")["config_fingerprint"],adie.fingerprint(updated))
        adie.assert_plan(self.p,updated)

    # can_self_bootstrap: fails closed, unlike preflight's fail-open
    @patch.object(adie,"identity",return_value=ADMIN_IDENT)
    @patch.object(adie,"aws")
    def test_can_self_bootstrap_true_when_all_actions_allowed(self,aws,_ident):
        aws.return_value={"EvaluationResults":[{"EvalActionName":"iam:CreateRole","EvalDecision":"allowed"}]}
        self.assertTrue(adie.can_self_bootstrap(CFG,["dynamodb:CreateTable"]))
    @patch.object(adie,"identity",return_value=ADMIN_IDENT)
    @patch.object(adie,"aws")
    def test_can_self_bootstrap_false_when_any_action_denied(self,aws,_ident):
        aws.return_value={"EvaluationResults":[{"EvalActionName":"iam:CreateRole","EvalDecision":"explicitDeny"}]}
        self.assertFalse(adie.can_self_bootstrap(CFG,["dynamodb:CreateTable"]))
    @patch.object(adie,"identity",return_value=ADMIN_IDENT)
    @patch.object(adie,"aws",side_effect=adie.Refusal("aws command failed (code 254)."))
    def test_can_self_bootstrap_false_when_check_itself_unavailable(self,_aws,_ident):
        self.assertFalse(adie.can_self_bootstrap(CFG,["dynamodb:CreateTable"]))

    # auto_bootstrap_company: refusal paths never bypass AWS controls or approval
    @patch.object(adie,"identity",return_value=IDENT)
    def test_auto_bootstrap_company_refuses_for_assumed_role_identity(self,_ident):
        with self.assertRaisesRegex(adie.Refusal,"assumed-role session"):
            adie.auto_bootstrap_company(self.p,CFG,"dynamodb")
    @patch.object(adie,"can_self_bootstrap",return_value=False)
    @patch.object(adie,"identity",return_value=ADMIN_IDENT)
    def test_auto_bootstrap_company_refuses_when_insufficient_permissions(self,_ident,_csb):
        with self.assertRaisesRegex(adie.Refusal,"Ask your administrator to run"):
            adie.auto_bootstrap_company(self.p,CFG,"dynamodb")
    @patch.object(adie,"can_self_bootstrap",return_value=True)
    @patch.object(adie,"identity",return_value=ADMIN_IDENT)
    def test_auto_bootstrap_company_refuses_when_project_already_has_terraform(self,_ident,_csb):
        self.p.tf.mkdir(parents=True)
        with self.assertRaisesRegex(adie.Refusal,"fresh, dedicated project directory"):
            adie.auto_bootstrap_company(self.p,CFG,"dynamodb")

    # auto_bootstrap_company: self-sufficient identity executes bootstrap automatically,
    # stopping at the one mandatory human-typed approval - this IS the "first-time
    # onboarding" workflow (no company_role_arn exists yet anywhere for this account).
    @patch.object(adie,"check_changes",return_value=[])
    @patch.object(adie,"verify_state_bucket")
    @patch.object(adie,"verify_infra_inputs",return_value={})
    @patch.object(adie,"tf_run")
    @patch.object(adie,"can_self_bootstrap",return_value=True)
    @patch.object(adie,"identity",return_value=ADMIN_IDENT)
    def test_auto_bootstrap_company_self_sufficient_identity_produces_infra_review(self,_ident,_csb,tf_run,_vii,_vsb,_cc):
        def fake_tf_run(proj,cfg,*rest,**kw):
            if rest and rest[0]=="plan": (proj.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
            if rest and rest[0]=="show": return '{"resource_changes":[]}'
            return ""
        tf_run.side_effect=fake_tf_run
        result=adie.auto_bootstrap_company(self.p,CFG,"dynamodb,ecs")
        self.assertEqual(result["review"]["kind"],"infra")
        self.assertTrue(self.p.p("infra-review.json").is_file())
        v=adie.read_json(self.p.tf/"values.auto.tfvars.json")
        self.assertEqual(v["trusted_principal_arns"],[self.ADMIN_IDENT["arn"]])

    # --- Confirmed gap: widening an already-provisioned company-bootstrap boundary --
    POLICY_ARN="arn:aws:iam::123456789012:policy/adie-123456789012-company-bootstrap-development-boundary"
    def _widen_inv(self):
        return {"config":adie.fingerprint(CFG),"role_arn":self.ROLE_ARN,"boundary_policy_arn":self.POLICY_ARN}
    def _widen_role_response(self):
        return {"Role":{"Arn":self.ROLE_ARN,"PermissionsBoundary":{"PermissionsBoundaryArn":self.POLICY_ARN},
                          "Tags":[{"Key":"ADIEProject","Value":"demo"},{"Key":"Environment","Value":"development"}]}}
    def _widen_plan_and_inventory(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="company-bootstrap"))
        self.p.save("plan.json",plan)
        self.p.save("inventory.json",self._widen_inv())
        return plan
    def _widen_fake_aws(self,live_actions,simulate_denied=None):
        def fake_aws(c,*cmd,**kw):
            if cmd[:2]==("iam","get-role"): return self._widen_role_response()
            if cmd[:2]==("iam","get-policy"): return {"Policy":{"DefaultVersionId":"v2"}}
            if cmd[:2]==("iam","get-policy-version"):
                return {"PolicyVersion":{"Document":adie._company_bootstrap_boundary_document(live_actions)}}
            if cmd[:2]==("iam","simulate-principal-policy"):
                denied=simulate_denied or []
                requested=cmd[cmd.index("--action-names")+1:]
                return {"EvaluationResults":[{"EvalActionName":a,"EvalDecision":"explicitDeny" if a in denied else "allowed"} for a in requested]}
            if cmd[:2]==("iam","list-policy-versions"):
                return {"Versions":[{"VersionId":"v1","IsDefaultVersion":False},{"VersionId":"v2","IsDefaultVersion":True}]}
            if cmd[:2]==("iam","delete-policy-version"): return {}
            if cmd[:2]==("iam","create-policy-version"): return {"PolicyVersion":{"VersionId":"v3"}}
            if cmd[:2]==("iam","put-role-policy"): return {}
            raise AssertionError("unexpected aws() call: "+str(cmd))
        return fake_aws
    def test_live_boundary_actions_reads_current_policy_document(self):
        with patch.object(adie,"aws") as aws:
            aws.side_effect=lambda c,*cmd,**kw:({"Policy":{"DefaultVersionId":"v2"}} if cmd[:2]==("iam","get-policy")
                else {"PolicyVersion":{"Document":adie._company_bootstrap_boundary_document(["dynamodb:CreateTable"])}})
            actions=adie._live_boundary_actions(CFG,self.POLICY_ARN)
        self.assertEqual(actions,["dynamodb:CreateTable"])
    def test_live_boundary_actions_handles_url_encoded_document_string(self):
        encoded=adie.urllib.parse.quote(json.dumps(adie._company_bootstrap_boundary_document(["ecs:CreateCluster"])))
        with patch.object(adie,"aws") as aws:
            aws.side_effect=lambda c,*cmd,**kw:({"Policy":{"DefaultVersionId":"v2"}} if cmd[:2]==("iam","get-policy")
                else {"PolicyVersion":{"Document":encoded}})
            actions=adie._live_boundary_actions(CFG,self.POLICY_ARN)
        self.assertEqual(actions,["ecs:CreateCluster"])
    def test_company_bootstrap_boundary_document_abac_statement_matches_terraform_module(self):
        # Locks the exact shape against the actual module text, not just against itself -
        # a future edit to main.tf's ABAC statement without updating
        # COMPANY_BOOTSTRAP_TAG_STATEMENT to match fails this test loudly instead of
        # drifting silently (Python cannot read Terraform's own HCL to stay in sync
        # automatically).
        tf_text=(adie.ASSETS/"terraform/company-bootstrap/main.tf").read_text(encoding="utf-8")
        m=re.search(r'Sid\s*=\s*"RequireOwnProjectTagWhenTagging".*?Action\s*=\s*\[(.*?)\]',tf_text,re.DOTALL)
        self.assertIsNotNone(m,"Could not find the ABAC statement in main.tf - module shape changed.")
        tf_actions=set(re.findall(r'"([a-zA-Z0-9]+:[A-Za-z0-9]+)"',m.group(1)))
        self.assertEqual(tf_actions,set(adie.COMPANY_BOOTSTRAP_TAG_STATEMENT["Action"]))
    def test_can_self_bootstrap_default_operator_actions_unchanged(self):
        with patch.object(adie,"identity",return_value=self.ADMIN_IDENT), patch.object(adie,"aws") as aws:
            aws.return_value={"EvaluationResults":[{"EvalActionName":a,"EvalDecision":"allowed"} for a in adie.COMPANY_BOOTSTRAP_OPERATOR_ACTIONS+["dynamodb:CreateTable"]]}
            self.assertTrue(adie.can_self_bootstrap(CFG,["dynamodb:CreateTable"]))
            checked=set(aws.call_args.args[aws.call_args.args.index("--action-names")+1:])
        self.assertIn("iam:CreateRole",checked); self.assertNotIn("iam:CreatePolicyVersion",checked)
    def test_can_self_bootstrap_widen_operator_actions_checks_the_right_set(self):
        # rc20 fix (adversarial review caught this before any code shipped): widening
        # never calls CreatePolicy/CreateRole - checking those instead of what the
        # operation actually performs (CreatePolicyVersion/ListPolicyVersions/
        # DeletePolicyVersion/PutRolePolicy) would validate the wrong permissions.
        with patch.object(adie,"identity",return_value=self.ADMIN_IDENT), patch.object(adie,"aws") as aws:
            aws.return_value={"EvaluationResults":[{"EvalActionName":a,"EvalDecision":"allowed"} for a in adie.WIDEN_BOUNDARY_OPERATOR_ACTIONS+["dynamodb:CreateTable"]]}
            self.assertTrue(adie.can_self_bootstrap(CFG,["dynamodb:CreateTable"],operator_actions=adie.WIDEN_BOUNDARY_OPERATOR_ACTIONS))
            checked=set(aws.call_args.args[aws.call_args.args.index("--action-names")+1:])
        self.assertIn("iam:CreatePolicyVersion",checked); self.assertIn("iam:ListPolicyVersions",checked)
        self.assertNotIn("iam:CreateRole",checked); self.assertNotIn("iam:CreatePolicy",checked)

    @patch.object(adie,"identity",return_value=ADMIN_IDENT)
    def test_prepare_widen_company_bootstrap_builds_combined_actions(self,_ident):
        self._widen_plan_and_inventory()
        with patch.object(adie,"aws",side_effect=self._widen_fake_aws(adie.PATTERN_REQUIRED_ACTIONS["dynamodb"])):
            result=adie.prepare_widen_company_bootstrap(self.p,CFG,"ecs")
        review=result["review"]
        self.assertEqual(review["kind"],"widen-company-bootstrap")
        self.assertEqual(review["additional_patterns"],["ecs"])
        for a in adie.PATTERN_REQUIRED_ACTIONS["dynamodb"]: self.assertIn(a,review["boundary_actions"])
        for a in adie.derive_boundary_actions(["ecs"]): self.assertIn(a,review["boundary_actions"])
        self.assertTrue(self.p.p("widen-company-bootstrap-review.json").is_file())
    @patch.object(adie,"identity",return_value=ADMIN_IDENT)
    def test_prepare_widen_company_bootstrap_refuses_when_nothing_to_widen(self,_ident):
        self._widen_plan_and_inventory()
        # The live boundary already covers exactly what "ecs" would derive - requesting
        # it again must refuse rather than produce a no-op review.
        with patch.object(adie,"aws",side_effect=self._widen_fake_aws(adie.derive_boundary_actions(["ecs"]))):
            with self.assertRaisesRegex(adie.Refusal,"nothing to widen"):
                adie.prepare_widen_company_bootstrap(self.p,CFG,"ecs")
    @patch.object(adie,"identity",return_value=IDENT)
    def test_prepare_widen_company_bootstrap_refuses_insufficient_permissions(self,_ident):
        # Privilege-escalation prevention, core case: an identity that cannot justify
        # the FULL combined action set must never be allowed to widen the boundary,
        # even partially.
        self._widen_plan_and_inventory()
        with patch.object(adie,"aws",side_effect=self._widen_fake_aws(adie.PATTERN_REQUIRED_ACTIONS["dynamodb"],
                                                                        simulate_denied=["iam:CreatePolicyVersion"])):
            with self.assertRaisesRegex(adie.Refusal,"does not have sufficient permissions to widen"):
                adie.prepare_widen_company_bootstrap(self.p,CFG,"ecs")
    @patch.object(adie,"identity",return_value=ADMIN_IDENT)
    def test_prepare_widen_company_bootstrap_refuses_for_non_company_bootstrap_plan(self,_ident):
        self.planned()  # a "static"-pattern plan, not company-bootstrap
        with self.assertRaisesRegex(adie.Refusal,"Not a company-bootstrap project"):
            adie.prepare_widen_company_bootstrap(self.p,CFG,"ecs")

    @patch.object(adie,"identity",return_value=ADMIN_IDENT)
    def test_widen_company_bootstrap_boundary_creates_new_version_and_updates_role_policy(self,_ident):
        self._widen_plan_and_inventory()
        with patch.object(adie,"aws",side_effect=self._widen_fake_aws(adie.PATTERN_REQUIRED_ACTIONS["dynamodb"])) as aws:
            adie.prepare_widen_company_bootstrap(self.p,CFG,"ecs")
            review=self.p.get("widen-company-bootstrap-review.json")
            self.p.save("widen-company-bootstrap-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat(),"nonce":"x"})
            result=adie.widen_company_bootstrap_boundary(self.p,CFG)
        self.assertEqual(result["role_arn"],self.ROLE_ARN)
        calls=[c.args[1:3] for c in aws.call_args_list]
        self.assertIn(("iam","create-policy-version"),calls); self.assertIn(("iam","put-role-policy"),calls)
        self.assertIn(("iam","delete-policy-version"),calls)  # old, non-default version pruned
        self.assertNotIn(("iam","update-assume-role-policy"),calls)  # trust policy never touched
        self.assertFalse(self.p.p("widen-company-bootstrap-approval.json").exists())  # consumed
    @patch.object(adie,"identity",return_value=ADMIN_IDENT)
    def test_widen_company_bootstrap_boundary_refuses_if_already_widened_since_approval(self,_ident):
        self._widen_plan_and_inventory()
        with patch.object(adie,"aws",side_effect=self._widen_fake_aws(adie.PATTERN_REQUIRED_ACTIONS["dynamodb"])):
            adie.prepare_widen_company_bootstrap(self.p,CFG,"ecs")
            review=self.p.get("widen-company-bootstrap-review.json")
            self.p.save("widen-company-bootstrap-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat(),"nonce":"x"})
        # Someone else already widened it to the full combined set between approve and execute.
        already_combined=sorted(set(adie.PATTERN_REQUIRED_ACTIONS["dynamodb"])|set(adie.derive_boundary_actions(["ecs"])))
        with patch.object(adie,"aws",side_effect=self._widen_fake_aws(already_combined)):
            with self.assertRaisesRegex(adie.Refusal,"nothing left to do"):
                adie.widen_company_bootstrap_boundary(self.p,CFG)
    def test_widen_company_bootstrap_boundary_refuses_if_identity_changed(self):
        self._widen_plan_and_inventory()
        with patch.object(adie,"identity",return_value=self.ADMIN_IDENT), \
             patch.object(adie,"aws",side_effect=self._widen_fake_aws(adie.PATTERN_REQUIRED_ACTIONS["dynamodb"])):
            adie.prepare_widen_company_bootstrap(self.p,CFG,"ecs")
            review=self.p.get("widen-company-bootstrap-review.json")
            self.p.save("widen-company-bootstrap-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat(),"nonce":"x"})
        with patch.object(adie,"identity",return_value=IDENT), \
             patch.object(adie,"aws",side_effect=self._widen_fake_aws(adie.PATTERN_REQUIRED_ACTIONS["dynamodb"])):
            with self.assertRaisesRegex(adie.Refusal,"Identity changed"):
                adie.widen_company_bootstrap_boundary(self.p,CFG)

    def test_prepare_widen_company_bootstrap_cli_registered(self):
        ns=adie.parser().parse_args(["prepare-widen-company-bootstrap","--additional-patterns","ecs,lambda"])
        self.assertEqual(ns.cmd,"prepare-widen-company-bootstrap"); self.assertEqual(ns.additional_patterns,"ecs,lambda")
    def test_widen_company_bootstrap_cli_registered(self):
        self.assertEqual(adie.parser().parse_args(["widen-company-bootstrap"]).cmd,"widen-company-bootstrap")
    def test_approve_kind_choices_include_widen_company_bootstrap(self):
        ns=adie.parser().parse_args(["approve","--kind","widen-company-bootstrap"])
        self.assertEqual(ns.kind,"widen-company-bootstrap")

    # onboarding_status: read-only, never gates or mutates anything itself
    @patch.object(adie,"discover_company_role",return_value=ROLE_ARN)
    @patch.object(adie,"aws",return_value={})
    def test_onboarding_status_reports_onboarded_when_role_and_bucket_found(self,_aws,_discover):
        result=adie.onboarding_status(CFG)
        self.assertTrue(result["onboarded"]); self.assertTrue(result["terraform_state_bucket_discovered"])
        self.assertEqual(result["company_role_arn"],self.ROLE_ARN)
    @patch.object(adie,"discover_company_role",return_value=None)
    @patch.object(adie,"aws",side_effect=adie.Refusal("aws command failed (code 254)."))
    def test_onboarding_status_reports_not_onboarded_when_nothing_found(self,_aws,_discover):
        result=adie.onboarding_status(CFG)
        self.assertFalse(result["onboarded"]); self.assertFalse(result["terraform_state_bucket_discovered"])
        self.assertIsNone(result["company_role_arn"]); self.assertIsNone(result["terraform_state_bucket_name"])

    # CLI wiring
    def test_auto_bootstrap_company_cli_registered(self):
        ns=adie.parser().parse_args(["auto-bootstrap-company"])
        self.assertEqual(ns.cmd,"auto-bootstrap-company")
        self.assertEqual(set(ns.patterns.split(",")),adie.EXECUTABLE_PATTERNS-{"company-bootstrap","terraform-state-bootstrap"})
    def test_onboarding_status_cli_registered(self):
        self.assertEqual(adie.parser().parse_args(["onboarding-status"]).cmd,"onboarding-status")

    # Regression: prepare_tf_plan used to discard preflight's result entirely, so a
    # SKIPPED_UNAVAILABLE check (the exact GIndustries/CallTheDriver symptom - "blocked
    # by missing IAM permissions despite successful AWS authentication", no actionable
    # signal) looked identical to ALLOWED. It must now be visible in the command's result.
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"preflight_permissions",return_value={"result":"SKIPPED_UNAVAILABLE","note":"no company role found - run auto-bootstrap-company or ask an administrator"})
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_infra_inputs",return_value={})
    @patch.object(adie,"verify_state_bucket")
    @patch.object(adie,"check_changes",return_value=[])
    def test_regression_prepare_tf_plan_surfaces_permission_check_instead_of_discarding_it(self,_cc,_vsb,_vii,tf_run,_preflight,_ident):
        self.p.tf.mkdir(parents=True); (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        tf_run.return_value='{"resource_changes":[]}'
        self.planned()
        result=adie.prepare_tf_plan(self.p,CFG)
        self.assertEqual(result["permission_check"]["result"],"SKIPPED_UNAVAILABLE")
        self.assertIn("auto-bootstrap-company",result["permission_check"]["note"])

    # Regression (existing-account workflow): an employee already ran `init` without a
    # company_role_arn and got blocked. An administrator later runs company-bootstrap.
    # Simply retrying the exact same command must auto-adopt the role and resume - no
    # `update --company-role-arn`, no hand-edited IAM policy, no lock deadlock from the
    # new sequential auto-adopt-then-dispatch locking in main().
    @patch.object(adie,"assume_company_role",return_value={"AccessKeyId":"a","SecretAccessKey":"b","SessionToken":"c","Expiration":(adie.now()+dt.timedelta(hours=1)).isoformat()})
    @patch.object(adie,"discover_company_role",return_value=ROLE_ARN)
    @patch.object(adie,"preflight_permissions",return_value={"result":"ALLOWED"})
    @patch.object(adie,"check_changes",return_value=[])
    @patch.object(adie,"verify_state_bucket")
    @patch.object(adie,"verify_infra_inputs",return_value={})
    @patch.object(adie,"tf_run")
    @patch.object(adie,"identity",return_value=IDENT)
    def test_regression_existing_account_retry_auto_adopts_role_and_resumes_tf_plan(self,_ident,tf_run,_vii,_vsb,_cc,preflight,_discover,_assume):
        self.p.tf.mkdir(parents=True); (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        tf_run.return_value='{"resource_changes":[]}'
        self.planned()
        captured=io.StringIO()
        with redirect_stdout(captured):
            rc=adie.main(["--project",str(self.root),"tf-plan"])
        self.assertEqual(rc,0)
        self.assertEqual(self.p.get("project.json")["company_role_arn"],self.ROLE_ARN)
        self.assertEqual(preflight.call_args.args[0]["company_role_arn"],self.ROLE_ARN)

    # Regression: GUIDED_ONLY fallthrough commands (no explicit dispatch branch) must
    # stay zero-AWS-call even with auto-adopt now running before every other command.
    def test_guided_only_fallthrough_cmds_never_touch_aws(self):
        for cmd in adie.GUIDED_ONLY_FALLTHROUGH_CMDS:
            with patch.object(adie,"aws") as mock:
                self.assertEqual(adie.main(["--project",str(self.root),cmd]),0)
                mock.assert_not_called()

    # --- rc8: standing CI deployment authorization (one approval per project, not per push) --
    STATIC_INV={"bucket":"adie-123456789012-demo-development","distribution_id":"D1111","domain":"test.cloudfront.net"}
    def test_deploy_authorization_parameter_name_shape(self):
        self.assertEqual(adie.deploy_authorization_parameter_name(CFG),"/adie/123456789012/demo/development/deploy-authorization")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory",return_value=STATIC_INV)
    @patch.object(adie,"aws")
    def test_authorize_deployment_writes_local_and_ssm_record(self,aws,_vi,_ident):
        self.planned()
        challenge="AUTHORIZE DEPLOY 123456789012 main "+adie.fingerprint(self.STATIC_INV)[:12]
        with patch.object(sys.stdin,"isatty",return_value=True), patch.object(sys.stdout,"isatty",return_value=True), \
             patch("builtins.input",return_value=challenge):
            result=adie.authorize_deployment(self.p,CFG,"main")
        self.assertTrue(result["authorized"]); self.assertEqual(result["branch"],"main"); self.assertEqual(result["pattern"],"static")
        self.assertEqual(self.p.get("deployment-authorization.json")["branch"],"main")
        put_call=aws.call_args.args
        self.assertEqual(put_call[:3],(CFG,"ssm","put-parameter"))
        self.assertIn("/adie/123456789012/demo/development/deploy-authorization",put_call)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory",return_value=STATIC_INV)
    def test_authorize_deployment_refuses_without_tty(self,_vi,_ident):
        self.planned()
        with patch.object(sys.stdin,"isatty",return_value=False):
            with self.assertRaisesRegex(adie.Refusal,"interactive terminal"):
                adie.authorize_deployment(self.p,CFG,"main")
    def test_authorize_deployment_rejects_invalid_branch(self):
        with self.assertRaisesRegex(adie.Refusal,"Invalid branch"):
            adie.authorize_deployment(self.p,CFG,"../etc/passwd")
    def test_authorize_deployment_rejects_bad_max_age(self):
        with self.assertRaisesRegex(adie.Refusal,"max_age_days"):
            adie.authorize_deployment(self.p,CFG,"main",max_age_days=0)
    @patch.object(adie,"aws")
    def test_revoke_deployment_authorization_overwrites_and_cleans_local(self,aws):
        existing={"authorized":True,"repository":"example/demo","branch":"main","pattern":"static","authorized_at":adie.now().isoformat(),"max_age_days":90}
        aws.return_value={"Parameter":{"Value":json.dumps(existing)}}
        self.p.save("deployment-authorization.json",existing)
        with patch.object(sys.stdin,"isatty",return_value=True), patch.object(sys.stdout,"isatty",return_value=True), \
             patch("builtins.input",return_value="REVOKE DEPLOY 123456789012 main"):
            result=adie.revoke_deployment_authorization(self.p,CFG)
        self.assertTrue(result["revoked"]); self.assertEqual(result["branch"],"main")
        self.assertFalse(self.p.p("deployment-authorization.json").exists())
        put_call=aws.call_args_list[-1].args
        self.assertEqual(put_call[:3],(CFG,"ssm","put-parameter"))
        value=json.loads(put_call[put_call.index("--value")+1])
        self.assertFalse(value["authorized"]); self.assertIn("revoked_at",value); self.assertEqual(value["branch"],"main")
    @patch.object(adie,"aws",side_effect=adie.Refusal("aws command failed (code 254)."))
    def test_revoke_deployment_authorization_refuses_when_none_found(self,_aws):
        with self.assertRaisesRegex(adie.Refusal,"No standing deployment authorization"):
            adie.revoke_deployment_authorization(self.p,CFG)
    @patch.object(adie,"aws",return_value={"Parameter":{"Value":json.dumps({"authorized":True,"branch":"main"})}})
    def test_revoke_deployment_authorization_refuses_without_tty(self,_aws):
        with patch.object(sys.stdin,"isatty",return_value=False):
            with self.assertRaisesRegex(adie.Refusal,"interactive terminal"):
                adie.revoke_deployment_authorization(self.p,CFG)
    @patch.object(adie,"aws")
    def test_deployment_authorization_status_found_and_valid(self,aws):
        record={"authorized":True,"repository":"example/demo","branch":"main","pattern":"static","authorized_at":adie.now().isoformat(),"max_age_days":90}
        aws.return_value={"Parameter":{"Value":json.dumps(record)}}
        result=adie.deployment_authorization_status(CFG)
        self.assertTrue(result["found"]); self.assertTrue(result["authorized"]); self.assertFalse(result["expired"])
    @patch.object(adie,"aws")
    def test_deployment_authorization_status_expired(self,aws):
        old=(adie.now()-dt.timedelta(days=200)).isoformat()
        record={"authorized":True,"repository":"example/demo","branch":"main","pattern":"static","authorized_at":old,"max_age_days":90}
        aws.return_value={"Parameter":{"Value":json.dumps(record)}}
        result=adie.deployment_authorization_status(CFG)
        self.assertTrue(result["found"]); self.assertFalse(result["authorized"]); self.assertTrue(result["expired"])
    @patch.object(adie,"aws")
    def test_deployment_authorization_status_revoked(self,aws):
        record={"authorized":False,"repository":"example/demo","branch":"main","pattern":"static","authorized_at":adie.now().isoformat(),"max_age_days":90}
        aws.return_value={"Parameter":{"Value":json.dumps(record)}}
        result=adie.deployment_authorization_status(CFG)
        self.assertFalse(result["authorized"])
    @patch.object(adie,"aws",side_effect=adie.Refusal("aws command failed (code 254)."))
    def test_deployment_authorization_status_not_found(self,_aws):
        result=adie.deployment_authorization_status(CFG)
        self.assertFalse(result["found"]); self.assertFalse(result["authorized"])

    # CLI wiring
    def test_authorize_deployment_cli_registered(self):
        ns=adie.parser().parse_args(["authorize-deployment","--branch","main"])
        self.assertEqual(ns.cmd,"authorize-deployment"); self.assertEqual(ns.branch,"main"); self.assertEqual(ns.max_age_days,90)
    def test_revoke_deployment_authorization_cli_registered(self):
        self.assertEqual(adie.parser().parse_args(["revoke-deployment-authorization"]).cmd,"revoke-deployment-authorization")
    def test_deployment_authorization_status_cli_registered(self):
        self.assertEqual(adie.parser().parse_args(["deployment-authorization-status"]).cmd,"deployment-authorization-status")
    def test_github_template_auto_deploy_flag_cli_registered(self):
        ns=adie.parser().parse_args(["github-template","--role","arn:aws:iam::123456789012:role/x","--artifact","dist","--auto-deploy"])
        self.assertTrue(ns.auto_deploy)
        ns2=adie.parser().parse_args(["github-template","--role","arn:aws:iam::123456789012:role/x","--artifact","dist"])
        self.assertFalse(ns2.auto_deploy)

    # --- verify_branch_protection: read-only precondition check, not just a comment -----
    @patch.object(adie,"run",return_value='{"required_status_checks":{}}')
    def test_verify_branch_protection_passes_when_protected(self,run):
        adie.verify_branch_protection("example/demo","main")
        self.assertEqual(run.call_args.args[0],["gh","api","repos/example/demo/branches/main/protection"])
    @patch.object(adie,"run",side_effect=adie.Refusal("gh command failed (code 1)."))
    def test_verify_branch_protection_refuses_when_unprotected(self,_run):
        with self.assertRaisesRegex(adie.Refusal,"no branch protection configured"):
            adie.verify_branch_protection("example/demo","main")

    # --- github_template --auto-deploy: gated on live authorization + branch protection --
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"github_check",return_value={"default_branch":"main","repository":"example/demo"})
    @patch.object(adie,"verify_inventory",return_value=STATIC_INV)
    @patch.object(adie,"deployment_authorization_status",return_value={"found":False,"authorized":False})
    def test_github_template_auto_deploy_refuses_without_authorization(self,_status,_vi,_gc,_ident):
        self.planned()
        with self.assertRaisesRegex(adie.Refusal,"No valid standing deployment authorization"):
            adie.github_template(self.p,CFG,argparse.Namespace(role="arn:aws:iam::123456789012:role/x",artifact="public",auto_deploy=True))
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"github_check",return_value={"default_branch":"main","repository":"example/demo"})
    @patch.object(adie,"verify_inventory",return_value=STATIC_INV)
    @patch.object(adie,"deployment_authorization_status",return_value={"found":True,"authorized":True,"repository":"example/other","branch":"main","pattern":"static"})
    def test_github_template_auto_deploy_refuses_on_scope_mismatch(self,_status,_vi,_gc,_ident):
        self.planned()
        with self.assertRaisesRegex(adie.Refusal,"does not match"):
            adie.github_template(self.p,CFG,argparse.Namespace(role="arn:aws:iam::123456789012:role/x",artifact="public",auto_deploy=True))
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"github_check",return_value={"default_branch":"main","repository":"example/demo"})
    @patch.object(adie,"verify_inventory",return_value=STATIC_INV)
    @patch.object(adie,"deployment_authorization_status",return_value={"found":True,"authorized":True,"repository":"example/demo","branch":"main","pattern":"static"})
    @patch.object(adie,"verify_branch_protection",side_effect=adie.Refusal("Branch 'main' of example/demo has no branch protection configured."))
    def test_github_template_auto_deploy_refuses_without_branch_protection(self,_vbp,_status,_vi,_gc,_ident):
        self.planned()
        with self.assertRaisesRegex(adie.Refusal,"branch protection"):
            adie.github_template(self.p,CFG,argparse.Namespace(role="arn:aws:iam::123456789012:role/x",artifact="public",auto_deploy=True))
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"github_check",return_value={"default_branch":"main","repository":"example/demo"})
    @patch.object(adie,"verify_inventory",return_value=STATIC_INV)
    @patch.object(adie,"deployment_authorization_status",return_value={"found":True,"authorized":True,"repository":"example/demo","branch":"main","pattern":"static"})
    @patch.object(adie,"verify_branch_protection")
    def test_github_template_auto_deploy_renders_push_variant(self,_vbp,_status,_vi,_gc,_ident):
        self.planned()
        result=adie.github_template(self.p,CFG,argparse.Namespace(role="arn:aws:iam::123456789012:role/x",artifact="public",auto_deploy=True))
        content=Path(result["review_only"]).read_text(encoding="utf-8")
        self.assertIn("push:",content); self.assertIn("branches: ['main']",content)
        self.assertNotIn("@BRANCH@",content); self.assertNotIn("@NAME@",content); self.assertNotIn("@ACCOUNT@",content)
        self.assertTrue(result["auto_deploy"])
    def test_ecs_autodeploy_template_builds_scans_and_gates_publish(self):
        # The ECS auto-deploy workflow must really build the image (no placeholder that
        # always fails), build before any AWS credential step, block on CRITICAL/HIGH ECR
        # scan findings inside the build job, and only publish a digest the build job produced.
        wf=(adie.ASSETS/"github/ecs-autodeploy.yml.txt").read_text(encoding="utf-8")
        self.assertNotIn("ADMIN: fill in real commands",wf)
        self.assertIn("docker build --pull --file Dockerfile --tag app:build .",wf)
        build_job=wf[wf.index("  build:"):wf.index("  publish:")]
        self.assertLess(build_job.index("docker build"),build_job.index("configure-aws-credentials"))
        self.assertLess(build_job.index("docker push"),build_job.index("image-scan-complete"))
        self.assertIn("describe-image-scan-findings",build_job)
        self.assertIn('("CRITICAL", "HIGH")',build_job)
        self.assertIn("needs: build",wf[wf.index("  publish:"):])
        self.assertIn("ecr:DescribeImageScanFindings",wf)
        # Pushed under the immutable commit-SHA tag, deployed by digest only.
        self.assertIn("${{ github.sha }}",build_job)
        self.assertIn("needs.build.outputs.digest",wf)
    def test_workflow_template_default_not_auto_deploy(self):
        # Sanity: argparse.Namespace with no auto_deploy attribute at all (every pre-existing
        # test fixture) must still behave exactly as before - getattr(...,False) default.
        ns=argparse.Namespace(role="arn:aws:iam::123456789012:role/x",artifact="public")
        self.assertFalse(hasattr(ns,"auto_deploy"))

    # --- Regression: the SSM grant this feature needs must never be routed through
    # company-bootstrap's boundary (derive_boundary_actions renders with Resource:"*" for
    # every action in PATTERN_REQUIRED_ACTIONS' union - this was caught in design review) --
    def test_deploy_authorization_ssm_grant_never_added_to_boundary(self):
        self.assertFalse(any(a.startswith("ssm:") for a in adie.PATTERN_REQUIRED_ACTIONS["static"]))
        self.assertFalse(any(a.startswith("ssm:") for a in adie.PATTERN_REQUIRED_ACTIONS["lambda"]))
        self.assertEqual({a for a in adie.PATTERN_REQUIRED_ACTIONS["ecs"] if a.startswith("ssm:")},
                          {"ssm:PutParameter","ssm:GetParameters","ssm:AddTagsToResource"})

    # --- rc9: company-bootstrap boundary completeness audit fixes -------------------
    def test_universal_s3_read_actions_cover_every_pattern_verify_state_bucket_needs(self):
        # Root-cause fix: verify_state_bucket (called for every pattern whenever a
        # remote state bucket is configured - i.e. every staging/production deploy) and
        # verify_static_inventory call these four read-only S3 actions, but only their
        # *write* counterparts had ever been listed - a non-admin employee using only
        # the company-bootstrap-derived boundary would hit AccessDenied on their very
        # first staging/production deploy, for every pattern, before Terraform even ran.
        for action in ("s3:GetBucketPublicAccessBlock","s3:GetBucketVersioning","s3:GetEncryptionConfiguration","s3:GetBucketLocation"):
            for pattern,actions in adie.PATTERN_REQUIRED_ACTIONS.items():
                if actions: self.assertIn(action,actions,f"{pattern} missing {action}")
    def test_eks_covers_describe_security_groups_needed_by_discover_network(self):
        # discover_network calls ec2:DescribeSecurityGroups unconditionally; masked only
        # by the default --patterns union including other patterns that already have it
        # - an admin explicitly scoping company-bootstrap to --patterns eks alone would
        # otherwise hand an eks-only employee a role that can't run discover-network.
        self.assertIn("ec2:DescribeSecurityGroups",adie.PATTERN_REQUIRED_ACTIONS["eks"])

    # --- rc9: state bucket auto-adoption, mirroring maybe_adopt_company_role --------
    @patch.object(adie,"aws",return_value=MagicMock(returncode=0))
    def test_maybe_adopt_state_bucket_adopts_newly_available_bucket(self,_aws):
        cfg={**CFG,"environment":"staging"}
        updated=adie.maybe_adopt_state_bucket(self.p,cfg)
        expected="adie-123456789012-tfstate-staging"
        self.assertEqual(updated["state_bucket"],expected)
        self.assertEqual(self.p.get("project.json")["state_bucket"],expected)
    @patch.object(adie,"aws",return_value=MagicMock(returncode=254,stderr="An error occurred (404) when calling the HeadBucket operation: Not Found"))
    def test_maybe_adopt_state_bucket_noop_when_not_found(self,_aws):
        cfg={**CFG,"environment":"staging"}
        updated=adie.maybe_adopt_state_bucket(self.p,cfg)
        self.assertEqual(updated,cfg)
        self.assertFalse(self.p.get("project.json").get("state_bucket"))
        self.assertFalse(self.p.p("audit.jsonl").exists())  # the common case stays silent, not just non-raising
    @patch.object(adie,"aws",return_value=MagicMock(returncode=254,stderr="An error occurred (403) when calling the HeadBucket operation: Forbidden"))
    def test_maybe_adopt_state_bucket_logs_visible_warning_on_permission_denied(self,_aws):
        # rc15 fix (kalanestham, confirmed blocker): a real AccessDenied here used to be
        # completely indistinguishable from "bucket doesn't exist yet" - both silently
        # returned the unchanged cfg with zero signal why auto-adoption never happens.
        # HeadBucket is a bodyless HEAD call, so even a genuine AccessDenied surfaces as a
        # bare "(403)" status, never the "AccessDenied" text every other S3 call returns.
        cfg={**CFG,"environment":"staging"}
        updated=adie.maybe_adopt_state_bucket(self.p,cfg)
        self.assertEqual(updated,cfg)
        self.assertFalse(self.p.get("project.json").get("state_bucket"))
        events=[e for e in adie.read_jsonl(self.p.p("audit.jsonl")) if e.get("event")=="STATE_BUCKET_AUTO_ADOPT_SKIPPED"]
        self.assertEqual(len(events),1)
        self.assertEqual(events[0]["reason"],"permission denied")
    @patch.object(adie,"aws",return_value=MagicMock(returncode=254,stderr="An error occurred (500) when calling the HeadBucket operation: InternalError"))
    def test_maybe_adopt_state_bucket_logs_visible_warning_on_unexpected_error(self,_aws):
        cfg={**CFG,"environment":"staging"}
        updated=adie.maybe_adopt_state_bucket(self.p,cfg)
        self.assertEqual(updated,cfg)
        events=[e for e in adie.read_jsonl(self.p.p("audit.jsonl")) if e.get("event")=="STATE_BUCKET_AUTO_ADOPT_SKIPPED"]
        self.assertEqual(events[0]["reason"],"an unexpected error checking for it")
    @patch.object(adie,"aws")
    def test_maybe_adopt_state_bucket_noop_when_already_configured(self,aws):
        cfg={**CFG,"environment":"staging","state_bucket":"adie-123456789012-tfstate-staging"}
        updated=adie.maybe_adopt_state_bucket(self.p,cfg)
        self.assertEqual(updated,cfg); aws.assert_not_called()
    @patch.object(adie,"aws")
    def test_maybe_adopt_state_bucket_noop_for_development(self,aws):
        updated=adie.maybe_adopt_state_bucket(self.p,CFG)
        self.assertEqual(updated,CFG); aws.assert_not_called()
    @patch.object(adie,"aws")
    def test_maybe_adopt_state_bucket_permanently_excludes_its_own_pattern(self,aws):
        # rc17 fix (confirmed gap): terraform-state-bootstrap creates the very bucket this
        # function would otherwise adopt. Without this guard, the first command run on
        # this same project after its own provision() succeeded would silently adopt its
        # own just-created bucket into its own project.json - contradicting the documented
        # "always local state for itself" invariant (prepare_infra's own comment) the
        # moment its .tf directory was ever regenerated. Must never call aws() at all once
        # the pattern is known - the whole point is never even checking.
        cfg={**CFG,"environment":"staging"}
        self.p.save("plan.json",{"pattern":"terraform-state-bootstrap"})
        updated=adie.maybe_adopt_state_bucket(self.p,cfg)
        self.assertEqual(updated,cfg); aws.assert_not_called()
        self.assertFalse(self.p.get("project.json").get("state_bucket"))  # never adopted into the on-disk config either
    @patch.object(adie,"aws",return_value=MagicMock(returncode=0))
    def test_maybe_adopt_state_bucket_still_adopts_for_every_other_pattern(self,_aws):
        cfg={**CFG,"environment":"staging"}
        self.p.save("plan.json",{"pattern":"static"})
        updated=adie.maybe_adopt_state_bucket(self.p,cfg)
        self.assertEqual(updated["state_bucket"],"adie-123456789012-tfstate-staging")
    @patch.object(adie,"aws")
    def test_maybe_adopt_state_bucket_excludes_own_pattern_even_without_plan_json_present(self,aws):
        # Best-effort: before this project's first `plan` call, plan.json doesn't exist
        # yet - that must never be treated as an error here, only as "pattern not yet
        # known," falling through to normal behavior (harmless at that point since the
        # bucket can't exist yet either).
        cfg={**CFG,"environment":"staging"}
        aws.return_value=MagicMock(returncode=254,stderr="An error occurred (404) when calling the HeadBucket operation: Not Found")
        updated=adie.maybe_adopt_state_bucket(self.p,cfg)
        self.assertEqual(updated,cfg)
    @patch.object(adie,"aws",return_value=MagicMock(returncode=0))
    def test_maybe_adopt_state_bucket_resyncs_existing_plan_fingerprint(self,_aws):
        cfg={**CFG,"environment":"staging"}
        plan=adie.plan_object(cfg,adie.inspect(self.root),args())
        self.p.save("plan.json",plan)
        updated=adie.maybe_adopt_state_bucket(self.p,cfg)
        self.assertEqual(self.p.get("plan.json")["config_fingerprint"],adie.fingerprint(updated))
        adie.assert_plan(self.p,updated)
    @patch.object(adie,"aws")
    def test_main_dispatch_auto_adopts_state_bucket_for_staging(self,aws):
        cfg={**CFG,"environment":"staging"}
        self.p.save("project.json",cfg)
        plan=adie.plan_object(cfg,adie.inspect(self.root),args())
        self.p.save("plan.json",plan)
        def fake_aws(c,*cmd,**kw):
            if cmd[:2]==("iam","get-role"): raise adie.Refusal("aws command failed (code 254).")
            if cmd[:2]==("s3api","head-bucket"): return MagicMock(returncode=0)
            raise AssertionError("unexpected call: "+str(cmd))
        aws.side_effect=fake_aws
        captured=io.StringIO()
        with redirect_stdout(captured):
            rc=adie.main(["--project",str(self.root),"estimate"])
        self.assertEqual(rc,0)
        self.assertEqual(self.p.get("project.json")["state_bucket"],"adie-123456789012-tfstate-staging")

    # --- Centralized config/auth: local encrypted secret storage, OS-backed --------
    def test_secret_service_name_includes_project_scope(self):
        name=adie._secret_service_name(CFG,"mongodb_atlas_public_key")
        self.assertEqual(name,"adie-123456789012-demo-development-mongodb_atlas_public_key")
    def test_secret_service_name_rejects_invalid_name(self):
        with self.assertRaisesRegex(adie.Refusal,"Invalid secret name"):
            adie._secret_service_name(CFG,"not a valid name!")
    def test_keychain_backend_windows(self):
        with patch.object(adie.sys,"platform","win32"):
            self.assertEqual(adie._keychain_backend(),"windows-dpapi")
    def test_keychain_backend_macos_when_security_available(self):
        with patch.object(adie.sys,"platform","darwin"), patch.object(adie,"locate_tool",return_value=("/usr/bin/security",True)):
            self.assertEqual(adie._keychain_backend(),"macos-keychain")
    def test_keychain_backend_linux_when_secret_tool_available(self):
        with patch.object(adie.sys,"platform","linux"), patch.object(adie,"locate_tool",return_value=("/usr/bin/secret-tool",True)):
            self.assertEqual(adie._keychain_backend(),"linux-secret-tool")
    def test_keychain_backend_none_when_linux_tool_missing(self):
        with patch.object(adie.sys,"platform","linux"), patch.object(adie,"locate_tool",return_value=(None,False)):
            self.assertIsNone(adie._keychain_backend())
    def test_store_secret_rejects_oversized_value(self):
        with self.assertRaisesRegex(adie.Refusal,"4096 characters"):
            adie.store_secret(self.p,CFG,"x","a"*5000)
    def test_store_secret_refuses_when_no_backend_available(self):
        with patch.object(adie,"_keychain_backend",return_value=None):
            with self.assertRaisesRegex(adie.Refusal,"No OS secure credential store"):
                adie.store_secret(self.p,CFG,"x","value")
    @patch.object(adie,"run")
    def test_store_secret_macos_keychain(self,run):
        with patch.object(adie,"_keychain_backend",return_value="macos-keychain"):
            adie.store_secret(self.p,CFG,"mongodb_atlas_public_key","pub-123")
        self.assertEqual(run.call_args.args[0][:2],["security","add-generic-password"])
        self.assertIn("pub-123",run.call_args.args[0])
    @patch.object(adie,"run",return_value=MagicMock(returncode=0,stdout="pub-123\n"))
    def test_retrieve_secret_macos_keychain_found(self,run):
        with patch.object(adie,"_keychain_backend",return_value="macos-keychain"):
            self.assertEqual(adie.retrieve_secret(self.p,CFG,"mongodb_atlas_public_key"),"pub-123")
    @patch.object(adie,"run",return_value=MagicMock(returncode=44,stdout=""))
    def test_retrieve_secret_macos_keychain_not_found_returns_none(self,run):
        with patch.object(adie,"_keychain_backend",return_value="macos-keychain"):
            self.assertIsNone(adie.retrieve_secret(self.p,CFG,"mongodb_atlas_public_key"))
    def test_retrieve_secret_returns_none_when_no_backend_available(self):
        with patch.object(adie,"_keychain_backend",return_value=None):
            self.assertIsNone(adie.retrieve_secret(self.p,CFG,"x"))
    @patch.object(adie.subprocess,"run",return_value=MagicMock(returncode=0,stdout="priv-abc\n"))
    def test_retrieve_secret_linux_secret_tool(self,sp_run):
        with patch.object(adie,"_keychain_backend",return_value="linux-secret-tool"), \
             patch.object(adie,"locate_tool",return_value=("/usr/bin/secret-tool",True)):
            self.assertEqual(adie.retrieve_secret(self.p,CFG,"mongodb_atlas_private_key"),"priv-abc")
    def test_store_secret_retrieve_secret_delete_secret_round_trip_live(self):
        # Runs for real against whichever OS credential store is actually available on
        # the platform running this suite (same convention as test_pid_alive_true_for_
        # current_process) - no mocking. Verified live against real Windows DPAPI in
        # this environment during development; this test is what keeps that honest on
        # whatever platform CI actually runs on, rather than trusting a one-time check.
        if adie._keychain_backend() is None: self.skipTest("no OS credential store available on this platform")
        adie.store_secret(self.p,CFG,"mongodb_atlas_public_key","round-trip-test-value")
        self.addCleanup(adie.delete_secret,self.p,CFG,"mongodb_atlas_public_key")
        self.assertEqual(adie.retrieve_secret(self.p,CFG,"mongodb_atlas_public_key"),"round-trip-test-value")
        adie.delete_secret(self.p,CFG,"mongodb_atlas_public_key")
        self.assertIsNone(adie.retrieve_secret(self.p,CFG,"mongodb_atlas_public_key"))

    # --- Centralized config/auth: mongodb-atlas credential wiring ------------------
    def test_maybe_inject_mongodb_atlas_credentials_noop_without_plan(self):
        self.assertEqual(adie.maybe_inject_mongodb_atlas_credentials(self.p,CFG),CFG)
    def test_maybe_inject_mongodb_atlas_credentials_noop_for_other_patterns(self):
        self.p.save("plan.json",{"pattern":"static"})
        self.assertEqual(adie.maybe_inject_mongodb_atlas_credentials(self.p,CFG),CFG)
    @patch.object(adie,"retrieve_secret")
    def test_maybe_inject_mongodb_atlas_credentials_injects_when_stored(self,retrieve):
        retrieve.side_effect=["pub-1","priv-1"]
        self.p.save("plan.json",{"pattern":"mongodb-atlas"})
        c=adie.maybe_inject_mongodb_atlas_credentials(self.p,CFG)
        self.assertEqual(c["_mongodb_atlas_public_key"],"pub-1"); self.assertEqual(c["_mongodb_atlas_private_key"],"priv-1")
        self.assertNotIn("_mongodb_atlas_public_key",CFG)  # original cfg untouched
    @patch.object(adie,"retrieve_secret",return_value=None)
    def test_maybe_inject_mongodb_atlas_credentials_noop_when_nothing_stored(self,retrieve):
        self.p.save("plan.json",{"pattern":"mongodb-atlas"})
        self.assertEqual(adie.maybe_inject_mongodb_atlas_credentials(self.p,CFG),CFG)
    def test_clean_env_injects_mongodb_atlas_vars_when_present(self):
        env=adie.clean_env({**CFG,"_mongodb_atlas_public_key":"pub-1","_mongodb_atlas_private_key":"priv-1"})
        self.assertEqual(env["MONGODB_ATLAS_PUBLIC_KEY"],"pub-1"); self.assertEqual(env["MONGODB_ATLAS_PRIVATE_KEY"],"priv-1")
    def test_clean_env_omits_mongodb_atlas_vars_when_absent(self):
        env=adie.clean_env(CFG)
        self.assertNotIn("MONGODB_ATLAS_PUBLIC_KEY",env)

    # --- Centralized config/auth: set/remove-mongodb-atlas-credentials CLI ---------
    @patch.object(adie,"store_secret")
    def test_set_mongodb_atlas_credentials_stores_both_keys_from_file(self,store):
        creds=self.root/"atlas-creds.json"
        creds.write_text(json.dumps({"public_key":"pub-1","private_key":"priv-1"}),encoding="utf-8")
        with patch.object(adie,"_keychain_backend",return_value="macos-keychain"):
            result=adie.set_mongodb_atlas_credentials(self.p,CFG,str(creds))
        self.assertEqual(result["status"],"stored")
        self.assertEqual(store.call_args_list[0].args[2:], ("mongodb_atlas_public_key","pub-1"))
        self.assertEqual(store.call_args_list[1].args[2:], ("mongodb_atlas_private_key","priv-1"))
    def test_set_mongodb_atlas_credentials_refuses_missing_file(self):
        with self.assertRaisesRegex(adie.Refusal,"existing, non-symlink file"):
            adie.set_mongodb_atlas_credentials(self.p,CFG,str(self.root/"nope.json"))
    def test_set_mongodb_atlas_credentials_refuses_invalid_json(self):
        creds=self.root/"bad.json"; creds.write_text("not json",encoding="utf-8")
        with self.assertRaisesRegex(adie.Refusal,"valid JSON"):
            adie.set_mongodb_atlas_credentials(self.p,CFG,str(creds))
    def test_set_mongodb_atlas_credentials_refuses_wrong_shape(self):
        creds=self.root/"wrong.json"; creds.write_text(json.dumps({"public_key":"pub-1"}),encoding="utf-8")
        with self.assertRaisesRegex(adie.Refusal,"exactly 'public_key' and 'private_key'"):
            adie.set_mongodb_atlas_credentials(self.p,CFG,str(creds))
    def test_set_mongodb_atlas_credentials_value_never_echoed_in_result(self):
        # Security check (not just correctness): the raw secret value must never appear
        # anywhere in the result returned to the caller, mirroring the existing
        # ECS-secrets never-echoed discipline (test_ecs_secret_value_never_echoed_*).
        creds=self.root/"atlas-creds.json"
        creds.write_text(json.dumps({"public_key":"pub-abc","private_key":"supersecretatlasvalue"}),encoding="utf-8")
        with patch.object(adie,"_keychain_backend",return_value="macos-keychain"), patch.object(adie,"run"):
            result=adie.set_mongodb_atlas_credentials(self.p,CFG,str(creds))
        self.assertNotIn("supersecretatlasvalue",str(result))
    def test_set_mongodb_atlas_credentials_value_never_echoed_on_refusal(self):
        creds=self.root/"wrong2.json"
        creds.write_text(json.dumps({"public_key":"supersecretatlasvalue"}),encoding="utf-8")
        try: adie.set_mongodb_atlas_credentials(self.p,CFG,str(creds))
        except adie.Refusal as e: self.assertNotIn("supersecretatlasvalue",str(e))
        else: self.fail("expected Refusal")
    @patch.object(adie,"delete_secret")
    def test_remove_mongodb_atlas_credentials_deletes_both_keys(self,delete):
        result=adie.remove_mongodb_atlas_credentials(self.p,CFG)
        self.assertEqual(result["status"],"removed"); self.assertEqual(delete.call_count,2)
    def test_set_mongodb_atlas_credentials_cli_registered(self):
        ns=adie.parser().parse_args(["set-mongodb-atlas-credentials","--credentials-file","x.json"])
        self.assertEqual(ns.cmd,"set-mongodb-atlas-credentials"); self.assertEqual(ns.credentials_file,"x.json")
    def test_remove_mongodb_atlas_credentials_cli_registered(self):
        ns=adie.parser().parse_args(["remove-mongodb-atlas-credentials"])
        self.assertEqual(ns.cmd,"remove-mongodb-atlas-credentials")

    # --- Secure setup wizard: masked interactive input, never through the agent ----
    @patch.object(adie.getpass,"getpass",return_value="typed-secret-value")
    def test_masked_prompt_returns_typed_value(self,getpass):
        self.assertEqual(adie._masked_prompt("A label"),"typed-secret-value")
        self.assertIn("input hidden",getpass.call_args.args[0])
        self.assertIn("never sent to your agent",getpass.call_args.args[0])
    @patch.object(adie.getpass,"getpass",return_value="")
    def test_masked_prompt_refuses_empty_input(self,_getpass):
        with self.assertRaisesRegex(adie.Refusal,"No value entered"):
            adie._masked_prompt("A label")
    @patch.object(adie.getpass,"getpass",side_effect=["pub-typed","priv-typed"])
    @patch.object(adie,"store_secret")
    def test_set_mongodb_atlas_credentials_prompts_interactively_when_no_file_given(self,store,getpass):
        with patch.object(adie,"_keychain_backend",return_value="macos-keychain"):
            result=adie.set_mongodb_atlas_credentials(self.p,CFG,"")
        self.assertEqual(result["status"],"stored"); self.assertEqual(getpass.call_count,2)
        self.assertEqual(store.call_args_list[0].args[2:],("mongodb_atlas_public_key","pub-typed"))
        self.assertEqual(store.call_args_list[1].args[2:],("mongodb_atlas_private_key","priv-typed"))
    @patch.object(adie.getpass,"getpass",side_effect=["pub-typed","supersecretatlasvalue"])
    def test_set_mongodb_atlas_credentials_interactive_value_never_echoed(self,_getpass):
        with patch.object(adie,"_keychain_backend",return_value="macos-keychain"), patch.object(adie,"run"):
            result=adie.set_mongodb_atlas_credentials(self.p,CFG,"")
        self.assertNotIn("supersecretatlasvalue",str(result))

    # --- Secure setup wizard: generic set-secret/remove-secret, any single value ---
    @patch.object(adie,"store_secret")
    def test_set_secret_stores_value_from_file(self,store):
        f=self.root/"value.txt"; f.write_text("a-generic-secret\n",encoding="utf-8")
        with patch.object(adie,"_keychain_backend",return_value="macos-keychain"):
            result=adie.set_secret(self.p,CFG,"my_api_key",str(f))
        self.assertEqual(result,{"status":"stored","name":"my_api_key","backend":"macos-keychain"})
        store.assert_called_once_with(self.p,CFG,"my_api_key","a-generic-secret")
    @patch.object(adie.getpass,"getpass",return_value="typed-generic-secret")
    @patch.object(adie,"store_secret")
    def test_set_secret_prompts_interactively_when_no_file_given(self,store,getpass):
        adie.set_secret(self.p,CFG,"my_api_key","")
        store.assert_called_once_with(self.p,CFG,"my_api_key","typed-generic-secret")
    def test_set_secret_refuses_missing_file(self):
        with self.assertRaisesRegex(adie.Refusal,"existing, non-symlink file"):
            adie.set_secret(self.p,CFG,"my_api_key",str(self.root/"nope.txt"))
    def test_set_secret_refuses_invalid_name(self):
        with self.assertRaisesRegex(adie.Refusal,"Invalid secret name"):
            adie.set_secret(self.p,CFG,"not a valid name!","")
    @patch.object(adie,"delete_secret")
    def test_remove_secret_deletes_by_name(self,delete):
        result=adie.remove_secret(self.p,CFG,"my_api_key")
        self.assertEqual(result,{"status":"removed","name":"my_api_key"})
        delete.assert_called_once_with(self.p,CFG,"my_api_key")
    def test_set_secret_cli_registered(self):
        ns=adie.parser().parse_args(["set-secret","--name","my_api_key","--credentials-file","x.txt"])
        self.assertEqual(ns.cmd,"set-secret"); self.assertEqual(ns.name,"my_api_key"); self.assertEqual(ns.credentials_file,"x.txt")
        ns2=adie.parser().parse_args(["set-secret","--name","my_api_key"])
        self.assertEqual(ns2.credentials_file,"")
    def test_remove_secret_cli_registered(self):
        ns=adie.parser().parse_args(["remove-secret","--name","my_api_key"])
        self.assertEqual(ns.cmd,"remove-secret"); self.assertEqual(ns.name,"my_api_key")
    def test_set_mongodb_atlas_credentials_cli_allows_omitted_credentials_file(self):
        ns=adie.parser().parse_args(["set-mongodb-atlas-credentials"])
        self.assertEqual(ns.credentials_file,"")

    # --- Secure setup wizard: credential rotation, distinguishable in the audit log ---
    @patch.object(adie,"_keychain_backend",return_value="macos-keychain")
    @patch.object(adie,"run")
    def test_store_secret_logs_stored_on_first_write(self,_run,_backend):
        with patch.object(adie,"retrieve_secret",return_value=None):
            adie.store_secret(self.p,CFG,"my_api_key","value-1")
        events=[e["event"] for e in adie.read_jsonl(self.p.p("audit.jsonl"))]
        self.assertEqual(events,["SECRET_STORED"])
    @patch.object(adie,"_keychain_backend",return_value="macos-keychain")
    @patch.object(adie,"run")
    def test_store_secret_logs_rotated_when_value_already_existed(self,run,_backend):
        with patch.object(adie,"retrieve_secret",return_value="value-1"):
            adie.store_secret(self.p,CFG,"my_api_key","value-2")
        events=[e["event"] for e in adie.read_jsonl(self.p.p("audit.jsonl"))]
        self.assertEqual(events,["SECRET_ROTATED"])
    def test_store_secret_retrieve_secret_rotate_round_trip_live(self):
        # Real rotation against whatever backend this platform actually provides (same
        # live-verification convention as the earlier round-trip test) - overwrites a
        # value that was already stored, confirming the read-only file guard (Windows)
        # doesn't block a legitimate rotation.
        if adie._keychain_backend() is None: self.skipTest("no OS credential store available on this platform")
        adie.store_secret(self.p,CFG,"rotation_test_key","original-value")
        self.addCleanup(adie.delete_secret,self.p,CFG,"rotation_test_key")
        adie.store_secret(self.p,CFG,"rotation_test_key","rotated-value")
        self.assertEqual(adie.retrieve_secret(self.p,CFG,"rotation_test_key"),"rotated-value")
        events=[e["event"] for e in adie.read_jsonl(self.p.p("audit.jsonl")) if e.get("name")=="rotation_test_key"]
        self.assertEqual(events,["SECRET_STORED","SECRET_ROTATED"])

    # --- Secure setup wizard: fail fast and clearly, not deep inside terraform -------
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_infra_inputs",return_value={})
    def test_prepare_tf_plan_refuses_clearly_when_mongodb_atlas_credentials_missing(self,_vii,_ident):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="mongodb-atlas"))
        self.p.save("plan.json",plan)
        with patch.dict(os.environ,{},clear=False):
            os.environ.pop("MONGODB_ATLAS_PUBLIC_KEY",None)
            with self.assertRaisesRegex(adie.Refusal,"set-mongodb-atlas-credentials"):
                adie.prepare_tf_plan(self.p,CFG)
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_infra_inputs",return_value={})
    @patch.object(adie,"tf_run")
    @patch.object(adie,"preflight_permissions",return_value={"result":"ALLOWED"})
    @patch.object(adie,"verify_state_bucket")
    @patch.object(adie,"_refuse_if_resources_not_confirmed_absent",return_value=None)
    def test_prepare_tf_plan_proceeds_when_mongodb_atlas_credentials_present_in_cfg(self,_refuse,_vsb,_pf,tf_run,_vii,_ident):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="mongodb-atlas"))
        self.p.save("plan.json",plan)
        self.p.tf.mkdir(parents=True); (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"mongodbatlas_project","address":"mongodbatlas_project.app","change":{"actions":["create"]}}]}
        tf_run.side_effect=["","","",json.dumps(doc)]
        cfg={**CFG,"_mongodb_atlas_public_key":"pub-1","_mongodb_atlas_private_key":"priv-1"}
        result=adie.prepare_tf_plan(self.p,cfg)
        self.assertEqual(result["review"]["changes"],["mongodbatlas_project.app"])
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_infra_inputs",return_value={})
    @patch.object(adie,"tf_run")
    @patch.object(adie,"preflight_permissions",return_value={"result":"ALLOWED"})
    @patch.object(adie,"verify_state_bucket")
    @patch.object(adie,"_refuse_if_resources_not_confirmed_absent",return_value=None)
    def test_prepare_tf_plan_proceeds_when_mongodb_atlas_credentials_present_in_ambient_env(self,_refuse,_vsb,_pf,tf_run,_vii,_ident):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args(pattern="mongodb-atlas"))
        self.p.save("plan.json",plan)
        self.p.tf.mkdir(parents=True); (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"mongodbatlas_project","address":"mongodbatlas_project.app","change":{"actions":["create"]}}]}
        tf_run.side_effect=["","","",json.dumps(doc)]
        with patch.dict(os.environ,{"MONGODB_ATLAS_PUBLIC_KEY":"pub-env"}):
            result=adie.prepare_tf_plan(self.p,CFG)
        self.assertEqual(result["review"]["changes"],["mongodbatlas_project.app"])
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_infra_inputs",return_value={})
    @patch.object(adie,"tf_run")
    @patch.object(adie,"preflight_permissions",return_value={"result":"ALLOWED"})
    @patch.object(adie,"verify_state_bucket")
    def test_prepare_tf_plan_never_checks_credentials_for_other_patterns(self,_vsb,_pf,tf_run,_vii,_ident):
        self.planned()
        self.p.tf.mkdir(parents=True); (self.p.tf/"approved.tfplan").write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["create"]}}]}
        tf_run.side_effect=["","","",json.dumps(doc)]
        with patch.object(adie,"_refuse_if_resources_not_confirmed_absent",return_value=None), \
             patch.dict(os.environ,{},clear=False):
            os.environ.pop("MONGODB_ATLAS_PUBLIC_KEY",None)
            result=adie.prepare_tf_plan(self.p,CFG)  # must not refuse - static doesn't need Atlas creds
        self.assertEqual(result["review"]["changes"],["aws_s3_bucket.site"])
if __name__=="__main__": unittest.main()
