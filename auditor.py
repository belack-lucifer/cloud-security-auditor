import json, boto3
from botocore.exceptions import ClientError

def audit_s3(s3=None):
    s3=s3 or boto3.client('s3'); findings=[]
    buckets=s3.list_buckets().get('Buckets',[])
    for b in buckets:
        name=b['Name']
        try:
            cfg=s3.get_public_access_block(Bucket=name)['PublicAccessBlockConfiguration']
            missing=[k for k,v in cfg.items() if not v]
            if missing: findings.append({'resource':name,'rule':'AWS-S3-001','severity':'high','detail':f'Public access block flags disabled: {missing}'})
        except ClientError as e:
            findings.append({'resource':name,'rule':'AWS-S3-ERR','severity':'unknown','detail':str(e)})
    return findings

def audit_mfa_iam(iam=None):
    iam=iam or boto3.client('iam'); out=[]
    paginator=iam.get_paginator('list_users')
    for page in paginator.paginate():
        for user in page.get('Users',[]):
            name=user['UserName']; devices=iam.list_mfa_devices(UserName=name).get('MFADevices',[])
            if not devices: out.append({'resource':name,'rule':'AWS-IAM-001','severity':'high','detail':'IAM user has no MFA device'})
    return out

def audit():
    return {'s3':audit_s3(),'iam':audit_mfa_iam()}

if __name__=='__main__': print(json.dumps(audit(),indent=2,default=str))
