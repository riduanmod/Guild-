from flask import Flask, request, jsonify
import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import encode_id_clan_pb2
import data_pb2
import reqClan_pb2
import time
import jwt
import my_pb2
import output_pb2
import binascii
from datetime import datetime
from urllib.parse import urlparse, parse_qs

app = Flask(__name__)

# ====================
# Config
# ====================
AES_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
AES_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

api_endpoints = {
    "IND": "https://client.ind.freefiremobile.com",
    "AMERICAS": "https://client.us.freefiremobile.com", 
    "DEFAULT": "https://clientbp.ggpolarbear.com"
}

# ====================
# Helper Functions
# ====================
def encrypt_message(plaintext, key_bytes, iv_bytes):
    cipher = AES.new(key_bytes, AES.MODE_CBC, iv_bytes)
    padded_message = pad(plaintext, AES.block_size)
    return cipher.encrypt(padded_message)

def get_oauth_token(uid, password):
    oauth_url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    payload = {
        'uid': uid,
        'password': password,
        'response_type': "token",
        'client_type': "2",
        'client_secret': "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
        'client_id': "100067"
    }
    headers = {
        'User-Agent': "GarenaMSDK/4.0.19P9(SM-M526B ;Android 13;pt;BR;)",
        'Connection': "Keep-Alive",
        'Accept-Encoding': "gzip"
    }

    oauth_response = requests.post(oauth_url, data=payload, headers=headers, timeout=10)
    if oauth_response.status_code == 200:
        oauth_data = oauth_response.json()
        if 'access_token' in oauth_data and 'open_id' in oauth_data:
            return oauth_data, None
    return None, "OAuth failed"

def major_login(access_token, open_id, key_bytes, iv_bytes, platform_type=4):
    try:
        game_data = my_pb2.GameData()
        game_data.timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        game_data.game_name = "free fire"
        game_data.game_version = 1
        game_data.version_code = "1.120.1"
        game_data.os_info = "Android OS 9 / API-28 (PI/rel.cjw.20220518.114133)"
        game_data.device_type = "Handheld"
        game_data.network_provider = "Verizon Wireless"
        game_data.connection_type = "WIFI"
        game_data.screen_width = 1280
        game_data.screen_height = 960
        game_data.dpi = "240"
        game_data.cpu_info = "ARMv7 VFPv3 NEON VMH | 2400 | 4"
        game_data.total_ram = 5951
        game_data.gpu_name = "Adreno (TM) 640"
        game_data.gpu_version = "OpenGL ES 3.0"
        game_data.user_id = "Google|74b585a9-0268-4ad3-8f36-ef41d2e53610"
        game_data.ip_address = "172.190.111.97"
        game_data.language = "en"
        game_data.open_id = open_id
        game_data.access_token = access_token
        game_data.platform_type = platform_type
        game_data.field_99 = str(platform_type)
        game_data.field_100 = str(platform_type)

        serialized_data = game_data.SerializeToString()
        encrypted_data = encrypt_message(serialized_data, key_bytes, iv_bytes)
        hex_encrypted_data = binascii.hexlify(encrypted_data).decode('utf-8')

        url = "https://loginbp.ggpolarbear.com/MajorLogin"
        headers = {
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Content-Type": "application/octet-stream",
            "Expect": "100-continue",
            "X-Unity-Version": "2018.4.11f1",
            "X-GA": "v1 1",
            "ReleaseVersion": "OB52"
        }
        edata = bytes.fromhex(hex_encrypted_data)

        response = requests.post(url, data=edata, headers=headers, timeout=10)

        if response.status_code == 200:
            try:
                example_msg = output_pb2.Garena_420()
                example_msg.ParseFromString(response.content)
                data_dict = {field.name: getattr(example_msg, field.name)
                             for field in example_msg.DESCRIPTOR.fields
                             if field.name not in ["binary", "binary_data", "Garena420"]}
            except:
                data_dict = response.json()

            if data_dict and "token" in data_dict:
                return {"token": data_dict["token"]}, None
        return None, "MajorLogin failed"
    except:
        return None, "MajorLogin error"

def get_access_token_from_eat(eat_token):
    try:
        url = f"https://api-otrss.garena.com/support/callback/?access_token={eat_token}"
        response = requests.get(url, allow_redirects=True, timeout=30, verify=False)
        
        if 'help.garena.com' in response.url:
            parsed = urlparse(response.url)
            params = parse_qs(parsed.query)
            
            if 'access_token' in params:
                access_token = params['access_token'][0]
                inspect_url = f"https://100067.connect.garena.com/oauth/token/inspect?token={access_token}"
                inspect_response = requests.get(inspect_url, timeout=15, verify=False)
                
                if inspect_response.status_code == 200:
                    token_data = inspect_response.json()
                    if 'open_id' in token_data and 'platform' in token_data:
                        return {
                            'success': True,
                            'access_token': access_token,
                            'open_id': token_data['open_id'],
                            'platform_type': token_data.get('platform', 4)
                        }
        return {'success': False, 'error': 'Invalid EAT token'}
    except:
        return {'success': False, 'error': 'EAT conversion error'}

def get_jwt_from_access_token(access_token):
    try:
        inspect_url = f"https://100067.connect.garena.com/oauth/token/inspect?token={access_token}"
        inspect_response = requests.get(inspect_url, timeout=15, verify=False)
        
        if inspect_response.status_code == 200:
            token_data = inspect_response.json()
            if 'open_id' in token_data:
                platform_type = token_data.get('platform', 4)
                open_id = token_data['open_id']
                
                key_bytes = AES_KEY[:16]
                iv_bytes = AES_IV[:16]
                login_result = major_login(access_token, open_id, key_bytes, iv_bytes, platform_type)
                if login_result:
                    return {
                        'success': True,
                        'jwt_token': login_result[0]['token'],
                        'platform_type': platform_type,
                        'open_id': open_id
                    }
        return {'success': False, 'error': 'Invalid Access Token'}
    except:
        return {'success': False, 'error': 'Access Token conversion error'}

def generate_jwt_from_credentials(uid, password):
    oauth_data, error = get_oauth_token(uid, password)
    if error:
        return None

    access_token = oauth_data['access_token']
    open_id = oauth_data['open_id']

    key_bytes = AES_KEY[:16]
    iv_bytes = AES_IV[:16]
    login_result, error = major_login(access_token, open_id, key_bytes, iv_bytes, 4)
    if error:
        return None
    return login_result['token']

def get_jwt_token_from_params(params):
    token = params.get('token')
    eat_token = params.get('eat_token')
    access_token = params.get('access_token')
    uid = params.get('uid')
    password = params.get('password')
    
    if token:
        return token, None
    
    if eat_token:
        eat_result = get_access_token_from_eat(eat_token)
        if eat_result.get('success'):
            access_token = eat_result['access_token']
            open_id = eat_result['open_id']
            platform_type = eat_result.get('platform_type', 4)
            
            key_bytes = AES_KEY[:16]
            iv_bytes = AES_IV[:16]
            login_result, error = major_login(access_token, open_id, key_bytes, iv_bytes, platform_type)
            if login_result:
                return login_result['token'], None
    
    if access_token:
        access_result = get_jwt_from_access_token(access_token)
        if access_result.get('success'):
            return access_result['jwt_token'], None
    
    if uid and password:
        jwt_token = generate_jwt_from_credentials(uid, password)
        if jwt_token:
            return jwt_token, None
    
    return None, "No valid authentication method provided"

def get_region_from_jwt(jwt_token):
    try:
        decoded = jwt.decode(jwt_token, options={"verify_signature": False})
        lock_region = decoded.get('lock_region', 'IND')
        region = lock_region
        if region and isinstance(region, str):
            return region.upper()
        return 'IND'
    except:
        return 'IND'

def get_region_type(region):
    region = region.upper()
    if region == "IND":
        return "IND"
    elif region in ["BR", "US", "NA", "SAC"]:
        return "AMERICAS"
    else:
        return "DEFAULT"

def encrypt_api(plain_text):
    plain_text = bytes.fromhex(plain_text)
    key = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
    iv = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(plain_text, AES.block_size)).hex()

def create_clan_payload(clan_id):
    try:
        message = reqClan_pb2.MyMessage()
        message.field_1 = int(clan_id)
        serialized_data = message.SerializeToString()
        cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
        encrypted_data = cipher.encrypt(pad(serialized_data, AES.block_size))
        return encrypted_data, None
    except:
        return None, "Payload creation failed"

def make_clan_request(jwt_token, clan_id, endpoint):
    try:
        region = get_region_from_jwt(jwt_token)
        region_type = get_region_type(region)
        base_url = api_endpoints.get(region_type, api_endpoints["DEFAULT"])
        
        encrypted_data, payload_error = create_clan_payload(clan_id)
        if payload_error:
            return None, payload_error, None
        
        url = f"{base_url}/{endpoint}"
        
        headers = {
            "Expect": "100-continue",
            "Authorization": f"Bearer {jwt_token}",
            "X-Unity-Version": "2018.4.11f1",
            "X-GA": "v1 1",
            "ReleaseVersion": "OB52",
            "Content-Type": "application/octet-stream",
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 11; SM-A305F Build/RP1A.200720.012)",
            "Host": base_url.replace("https://", ""),
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip"
        }

        response = requests.post(url, headers=headers, data=encrypted_data, timeout=30)
        
        try:
            resp_info = data_pb2.response()
            resp_info.ParseFromString(response.content)
            
            result = {}
            fields = ['id', 'special_code', 'status_code', 'error_code']
            
            for field in fields:
                if hasattr(resp_info, field):
                    value = getattr(resp_info, field)
                    if value is not None and value != 0 and value != "":
                        result[field] = value
            
            return response, None, result
            
        except:
            try:
                decoded_text = response.content.decode('utf-8', errors='ignore').strip()
                return response, None, {'raw_text': decoded_text}
            except:
                return response, None, {'raw_hex': response.content.hex()}
            
    except requests.Timeout:
        return None, "Request timeout", None
    except:
        return None, "Network error", None

def get_guild_name_with_token(guild_id, jwt_token):
    try:
        region = get_region_from_jwt(jwt_token)
        region_type = get_region_type(region)
        base_url = api_endpoints.get(region_type, api_endpoints["DEFAULT"])

        my_data = encode_id_clan_pb2.MyData()
        my_data.field1 = int(guild_id)
        my_data.field2 = 1

        data_bytes = my_data.SerializeToString()
        encrypted_hex = encrypt_api(data_bytes.hex())

        url = base_url + "/GetClanInfoByClanID"
        headers = {
            'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)',
            'Connection': 'Keep-Alive',
            'Expect': '100-continue',
            'Authorization': f'Bearer {jwt_token}',
            'X-Unity-Version': '2018.4.11f1',
            'X-GA': 'v1 1',
            'ReleaseVersion': 'OB52',
            'Content-Type': 'application/x-www-form-urlencoded',
        }

        response = requests.post(url, headers=headers, data=bytes.fromhex(encrypted_hex), timeout=8)
        
        if response.status_code == 200:
            msg = data_pb2.response()
            msg.ParseFromString(response.content)
            guild_name = getattr(msg, "special_code", "Unknown")
            return guild_name
        return "Unknown"
    except:
        return "Unknown"

# ====================
# Routes
# ====================
@app.route("/join", methods=["GET"])
def join_guild_route():
    try:
        guild_id = request.args.get("guild_id")
        token = request.args.get("token")
        eat_token = request.args.get("eat_token")
        access_token = request.args.get("access_token")
        uid = request.args.get("uid")
        password = request.args.get("password")
        
        if not guild_id:
            return jsonify({
                "success": False,
                "error": "guild_id is required"
            }), 400
        
        try:
            guild_id = int(guild_id)
        except:
            return jsonify({
                "success": False,
                "error": "guild_id must be a number"
            }), 400
        
        params = {
            'token': token,
            'eat_token': eat_token,
            'access_token': access_token,
            'uid': uid,
            'password': password
        }
        
        jwt_token, error = get_jwt_token_from_params(params)
        if error:
            return jsonify({
                "success": False,
                "error": f"Authentication failed: {error}"
            }), 400
        
        region = get_region_from_jwt(jwt_token)
        guild_name = get_guild_name_with_token(guild_id, jwt_token)
        
        response, error, raw_response = make_clan_request(jwt_token, guild_id, "RequestJoinClan")
        
        if error:
            return jsonify({
                "success": False,
                "error": error,
                "message": f"Failed to join guild: {error}",
                "guild_id": guild_id,
                "guild_name": guild_name,
                "region": region,
                "http_status": response.status_code if response else None,
                "raw_response": raw_response
            }), 400
        
        return jsonify({
            "success": True,
            "message": "Guild join request sent successfully",
            "guild_id": guild_id,
            "guild_name": guild_name,
            "region": region,
            "status_code": response.status_code if response else 200,
            "raw_response": raw_response
        })
        
    except Exception as e:
        return jsonify({
            "success": False,
            "error": f"Join request failed: {str(e)}"
        }), 500

@app.route("/leave", methods=["GET"])
def leave_guild_route():
    try:
        guild_id = request.args.get("guild_id")
        token = request.args.get("token")
        eat_token = request.args.get("eat_token")
        access_token = request.args.get("access_token")
        uid = request.args.get("uid")
        password = request.args.get("password")
        
        if not guild_id:
            return jsonify({
                "success": False,
                "error": "guild_id is required"
            }), 400
        
        try:
            guild_id = int(guild_id)
        except:
            return jsonify({
                "success": False,
                "error": "guild_id must be a number"
            }), 400
        
        params = {
            'token': token,
            'eat_token': eat_token,
            'access_token': access_token,
            'uid': uid,
            'password': password
        }
        
        jwt_token, error = get_jwt_token_from_params(params)
        if error:
            return jsonify({
                "success": False,
                "error": f"Authentication failed: {error}"
            }), 400
        
        region = get_region_from_jwt(jwt_token)
        guild_name = get_guild_name_with_token(guild_id, jwt_token)
        
        response, error, raw_response = make_clan_request(jwt_token, guild_id, "QuitClan")
        
        if error:
            return jsonify({
                "success": False,
                "error": error,
                "message": f"Failed to leave guild: {error}",
                "guild_id": guild_id,
                "guild_name": guild_name,
                "region": region,
                "http_status": response.status_code if response else None,
                "raw_response": raw_response
            }), 400
        
        return jsonify({
            "success": True,
            "message": "Guild leave request sent successfully",
            "guild_id": guild_id,
            "guild_name": guild_name,
            "region": region,
            "status_code": response.status_code if response else 200,
            "raw_response": raw_response
        })
        
    except Exception as e:
        return jsonify({
            "success": False,
            "error": f"Leave request failed: {str(e)}"
        }), 500

if __name__ == "__main__":
    app.run(debug=False, host='0.0.0.0', port=5001)