import socket
import threading
import tkinter as tk
from tkinter import scrolledtext  
import struct
import os
import random
import time
from tkinter import filedialog
HEADER_SIZE = 15


closeSignal = threading.Event()

def chooseSaveDirectory():
    directory_path = filedialog.askdirectory(
        title="Select a Directory"
    )
    return directory_path 

class node:
    def __init__(self,target_ip, target_port, listening_prot): #define node
        self.listening_port = listening_prot
        self.target_ip = target_ip
        self.target_port = target_port
        self.connected_nodes = []
        self.connected = False
        self.wait_response = None
        self.rootDir = None
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.handshake_event = threading.Event()
        self.watingEvent = threading.Event()
        self.reset_event = threading.Event() 
        self.listening_event = threading.Event()
        self.handshake_response = None
        self.handshake_process = False
        self.interface = None
        self.text_area = None
        self.listening = True
        self.corruption = False
        self.FileTransfer = False
        self.TextTransfer = False
        self.keepAliveResponse = None
        self.is_bound = False
        self.fragmentSize = 1452 - HEADER_SIZE  

    def append_message(self, message):
        self.text_area.insert(tk.END, message + "\n\n")
        self.text_area.yview(tk.END) 
        

    def create_sending_interface(self):
        self.interface = tk.Tk() 
        self.interface.title(f'connection with {self.target_ip}:{self.target_port}')
        self.text_area =scrolledtext.ScrolledText(self.interface, wrap=tk.WORD, width=60, height=15)
        self.text_area.grid(row=0, column=0, padx=10, pady=10)
        
        tk.Label(self.interface, text="Message").grid(row=1, column=0)
        message_entry = tk.Entry(self.interface, width=40)
        message_entry.grid(row=2, column=0, padx=10, pady=5)

        tk.Label(self.interface, text="Fragment size: ").grid(row=2, column=1)
        fragment_size_entry = tk.Entry(self.interface)
        fragment_size_entry.grid(row=2, column=2)
        SetFragmentBtn = tk.Button(self.interface, text="Set fragment size", command=lambda: self.setFragment(fragment_size_entry.get()))
        SetFragmentBtn.grid(row=2, column=3, padx=10, pady=5)
                          
        send_btn = tk.Button(self.interface, text="Send messasge", command=lambda: self.prepare_message(message_entry.get()))
        send_btn.grid(row=3, column=0, padx=10, pady=5)
        self.interface.after(0, self.append_message, f'[SERVER] connection to {self.target_ip}:{self.target_port} established')
        FileSendBtn = tk.Button(self.interface, text="Send file", command=lambda: self.chooseFile(),width=15)
        FileSendBtn.grid(row=4, column=0, padx=10, pady=5)
       
        dirChangeBtn = tk.Button(self.interface, text="Change Directory", command=lambda: self.changeDirectory())
        dirChangeBtn.grid(row=3, column=1, padx=10, pady=5)


        CorruptButton = tk.Button(self.interface, text="Corrupt fragments", command=lambda: self.setCorruption())
        CorruptButton.grid(row=4, column=1, padx=10, pady=5)
        
        CloseBtn = tk.Button(self.interface, text="Terminate connection", command=lambda: self.on_close())
        CloseBtn.grid(row=0,column=2)

        self.interface.mainloop()

    def on_close(self, unactive = False):
        if self.connected:
            if not unactive:
                seq_num, ack_num = self.getAckSeq()
                print('Termination started, sending Termination mesage')
                if self.preSendMesssage("1",6, seq_num, ack_num):
                    print('ACK reieved, sending termination confirmation')
                    self.send_message("2",6, seq_num, ack_num)
                    print('[Client] Connection safely terminated')
                elif self.connected:
                    print('[Client] Connection terminated by force')
            else:
                print('[Client] Connection terminated by force')
            self.connected = False
            self.socket.close()            
            closeSignal.set()


    def keep_alive_message(self): 
        result = self.send_message("1",5, 0, 0, 1)
        return result
        
    def keep_alive(self):
        counter = 0
        self.keepAliveResponse = None
        while self.connected:
              
                self.reset_event.clear()
                if self.reset_event.wait(timeout=5):
                    self.reset_event.clear() 
                elif self.connected:
                    result = self.keep_alive_message() 
                    self.keepAliveResponse = None
                    if result is not None:
                        print('Connection alive!') 
                        self.keepAliveResponse = True
                        counter = 0
                    else:
                        print('Other peer not responding') 
                        counter += 1

                if counter == 3:  
                    self.keepAliveResponse = False
                    self.on_close(True)
        
    def waitForKeepAlive(self):
        self.keepAliveResponse = None
        while self.keepAliveResponse == None:
            pass
        return self.keepAliveResponse

    def setFragment(self, size):
        if size.isdigit() == False or int(size) > (1452 - HEADER_SIZE) or int(size) < 1:
            self.fragmentSize = 1452-HEADER_SIZE
            print(f'Fragment size changed to {self.fragmentSize}')
        else:
            self.fragmentSize = int(size)+HEADER_SIZE
            print(f'Fragment size changed to {size}')

    def changeDirectory(self):
        res = chooseSaveDirectory()
        if res != "":
            self.rootDir = res
            print('[CLIENT] Saving directory changed')

    def getAckSeq(self, default = True):
        if default:
            seq_num = self.connected_nodes['Sequence_number'] + 1 
            ack_num = self.connected_nodes['ACK_number']
            self.connected_nodes['Sequence_number'] += 1 
        else:
            seq_num = self.connected_nodes['Sequence_number'] 
            ack_num = self.connected_nodes['ACK_number']
        return seq_num, ack_num
            
    def setCorruption(self):
        self.corruption = not self.corruption  
        if self.corruption:
            print('Random fragments will be corrupted')
        else:
            print('Fragments will not be corrupted intentionally')

    def calculate_crc(self,data, poly: int = 0x1021, init_crc: int = 0xFFFF):
        if not isinstance(data, bytes):
            data = data.encode('utf-8')

        crc = init_crc
        for byte in data:
            crc ^= byte << 8  
            for _ in range(8):  
                if crc & 0x8000: 
                    crc = (crc << 1) ^ poly 
                else:
                    crc <<= 1 
                crc &= 0xFFFF 
        
        return crc

    def resend(self,chunk,type, seq_num, ack_num):
        count = 1
        result = '1'
        while result != "0" and count < 4:
            print(f'[SERVER] Fragment not sent, resending...')
            if self.corruption and type in [2,4]:
                checksum = self.calculate_crc(chunk)
                if random.randint(0,100) < 15 and chunk != b"<END>":
                    checksum += 1
            result = self.send_message(chunk,type, seq_num, ack_num)
            count += 1
        if count == 4 and result != "0":
            self.interface.after(0, self.append_message, f'[SERVER] Trying to reconnect...')
            self.interface.update() 
            print('[SERVER] Trying to reconnect...')
            res = self.waitForKeepAlive()
            if res == True:
                self.resend(chunk,type, seq_num, ack_num)
            else:
                return False
        else:
            return True

    def preSendMesssage(self,message,type, seq_num, ack_num):
        result = self.send_message(message,type, seq_num, ack_num)
        if result != "0":
            if self.resend(message,type, seq_num, ack_num) == False:
                self.interface.after(0, self.append_message, f'[SERVER] Message not sent.')
                self.interface.update() 
                return False
        return True

    def chooseFile(self):
        file_path = filedialog.askopenfilename(
            title="Select a file",
            filetypes=[("All Files", "*.*")]
        )
        file_name = os.path.basename(file_path)
        if file_name != "":
            self.prepare_file(file_name, file_path)
        else:
            print("Invalid File")

    def prepare_file(self, message, file):
        if not self.connected:
            return
        type = 4
        seq_num, ack_num = self.getAckSeq()
        if self.preSendMesssage(message,type, seq_num, ack_num) == True:
            fileSize = os.path.getsize(file)
            self.interface.after(0, self.append_message, f'[SERVER] Sending {file}')
            self.interface.update() 
            size = 0
            completed = True
            lastChunk = None
            with open(file, 'rb') as f:
                fragment_num = 0
                while chunk := f.read(self.fragmentSize-HEADER_SIZE):
                    size += len(chunk)
                    lastChunk = chunk
                    fragment_num += 1
                    seq_num, ack_num = self.getAckSeq()
                    
                    result = self.send_message(chunk,type, seq_num, ack_num)
                    if result != "0":
                        if self.resend(chunk,type, seq_num, ack_num) == False:
                            completed = False
                            print('[CLIENT] Message not sent!')
                            break
                    print(f'[SERVER] Sending {message} fragment {fragment_num}, Sent: {size} bytes')

            seq_num, ack_num = self.getAckSeq(False)
            if completed:
                self.preSendMesssage(b"<END>",type, seq_num, ack_num)
                self.interface.after(0, self.append_message, f'[SERVER] Transfer of file: {file} completed.\n \t Number of fragments: {fragment_num} of size {self.fragmentSize- HEADER_SIZE} \n \t size: {size} \n \t Size of last fragment: {len(lastChunk)}')
                self.interface.update() 

    def prepare_message(self,message):
        if not self.connected:
            return
        if self.fragmentSize == None:
            self.fragmentSize = 1039
        
        completed = True
        type = 2
        print(f'[SERVER] Sending {message}')
        for i in range(0, len(message), self.fragmentSize - HEADER_SIZE):
            chunk = message[i:i + self.fragmentSize -HEADER_SIZE] 
            seq_num, ack_num = self.getAckSeq()
            if self.preSendMesssage(chunk,type, seq_num, ack_num) == False:
                completed = False
                break

        if completed:
            seq_num, ack_num = self.getAckSeq(False)
            self.preSendMesssage(b"<END>",type, seq_num, ack_num)
            self.interface.after(0, self.append_message, f'[CLIENT] Message sent: \'{message}\'')
            self.interface.update() 
            
    def encode_message(self,type_field, seq_num, ack_num, checksum, data): 
        header_format = '!B I I I H'
        data_binary = None
        if isinstance(data, bytes):
            data_binary = data  
        else:
            data_binary = data.encode('utf-8')  
        data_length = len(data_binary)

        header = struct.pack(
            header_format,
            type_field,        
            seq_num,          
            ack_num, 
            checksum,           
            data_length         
        )
        packet = header + data_binary
        return packet

    def parse(self, packet, binaryData = False):
        header_format = '!B I I I H'
        header_size = struct.calcsize(header_format)  

        header = packet[:header_size]
        type_field, seq_num, ack_num, checksum, data_length = struct.unpack(header_format, header)

        data_binary = packet[header_size:header_size + data_length]
        if (binaryData == False):
            data = data_binary.decode('utf-8')

        if (not binaryData):
            return {
                "Type": type_field,
                "Sequence number": seq_num,
                "ACK number": ack_num,
                "Checksum": checksum,
                "Data length": data_length,
                "Data": data
            }
        else:
            return {
                "Type": type_field,
                "Sequence number": seq_num,
                "ACK number": ack_num,
                "Checksum": checksum,
                "Data length": data_length,
                "Data": data_binary
            }

    def iniciate_handshake(self,round):
        message = self.encode_message(1, 0, 0, 1, round) 
        self.socket.sendto(message, (self.target_ip, int(self.target_port)))

        if round == '1': 
            handshake_msg = 'Handshake request'
        elif round == '2':
            handshake_msg = 'request AKC'

        print(f'[CLIENT]  handshake in progress, waiting for response... message sent: [{handshake_msg}] \n ') 
        
        self.handshake_event.wait(timeout=5) 
        
        if self.handshake_response is not None: 

            if int(self.handshake_response['Data']) == 2:
                message = self.encode_message(1, 0, 0,1, '3')
                self.socket.sendto(message, (self.target_ip, int(self.target_port)))
            self.connected_nodes = {
                'Sequence_number': 0,
                'ACK_number': 1
            }

        else:
            print("[CLIENT] Handshake failed\n")
            self.target_port = None
            self.target_ip = None
            self.connected = False
            self.connected_nodes= []
            
        self.handshake_process = False
        self.handshake_event.clear()
        self.handshake_response = None

    def message_response_wait(self):
        self.watingEvent.wait(timeout=1)  
        response = self.wait_response
        if response == "0":
            self.wait_response = response
        self.watingEvent.clear()

    def send_message(self,message,type, seq_num, ack_num, checksum = None):
        if not self.connected:
            self.handshake_process = True
            handshakeThread = threading.Thread(target=self.iniciate_handshake, args=('1'))
            handshakeThread.start()
            handshakeThread.join()

        elif self.connected:
                checksum = self.calculate_crc(message)
                if self.corruption and type in [2,4]:
                    if random.randint(1,100) < 10 and message != b"<END>":
                        checksum += 1
                data = self.encode_message(type, seq_num, ack_num,checksum, message)
                self.socket.sendto(data, (self.target_ip, int(self.target_port)))
                
                if type == 2 or type == 4 or type == 5 or type == 6:
                    waitThread = threading.Thread(target=self.message_response_wait)
                    waitThread.start()
                    waitThread.join()
                    copy_response = self.wait_response
                    self.wait_response = None                        
                    return copy_response

        else:
            print(f'[SERVER] connection failed')


    def handshake(self,message,addr):
        if self.connected: 
            return
        (addr_ip, addr_port) = addr

        if int(message['Data']) == 1: 
            self.handshake_process = True 
           
            self.target_port = addr_port 
            self.target_ip = addr_ip

            print(f'[LISTEN] Handshake request accepted, sending confirmation')
            
            handshakeThread = threading.Thread(target=self.iniciate_handshake, args=('2')) # sends confirmation
            handshakeThread.start()
            

        elif self.handshake_process and (int(message['Data']) == 2 or int(message['Data']) == 3): #handshake confirmation handler

            self.handshake_response = message #sets handshake response

            print(f'[LISTEN] Handshake response received: {message["Data"]} - Accepted \n')
            print(f'[CLIENT] Connection established\n')

            self.connected = True 
            self.handshake_event.set() # stops the timer
            self.target_ip = addr_ip
            self.rootDir = chooseSaveDirectory()
            self.target_port = addr_port
            interface.after(0, interface.destroy)
            interface_thread = threading.Thread(target=self.create_sending_interface)
            interface_thread.start()
            keepAliveThread = threading.Thread(target = self.keep_alive)
            keepAliveThread.start()
            

    def send_confirmation(self,message, ack = False, update = True):
        type = 3
        if message['Data'] != '<END>' and message['Data'] != b'<END>' and message['Type'] != 5:
            seq_num = self.connected_nodes['ACK_number'] 
            ack_num = self.connected_nodes['ACK_number'] + 1
        else:
            seq_num = self.connected_nodes['ACK_number'] - 1
            ack_num = self.connected_nodes['ACK_number']
        checkCrc = self.calculate_crc(message['Data'])

        if checkCrc != message['Checksum'] and message['Type'] != 5:
            ack = True
        
        if ack == False:
            if update and message['Data'] != '<END>' and message['Data'] != b'<END>':
                self.connected_nodes['ACK_number'] += 1
            self.send_message(b"0",type, seq_num, ack_num, 1)
            return 0
        else:
            print('Fragment corrupted')
            self.send_message(b"1",type, seq_num, ack_num-1, 1)
            return 1

    def listen(self):
        fileBytes = b""
        textBytes = ""
        corrupted = 0
        corruptedMsg = 0
        termination = False
        while True:
            try:
                data, addr = self.socket.recvfrom(5000)
                message = self.parse(data,True)
                self.reset_event.set()
                if int(message['Type']) == 4:
                    if self.send_confirmation(message) == 0:
                        if not self.FileTransfer:
                            message = self.parse(data)
                            wholeSize = 0
                            count = 0
                            corrupted = 0
                            fileBytes = b""
                            savePath = self.rootDir
                            savePath += f"\\{message['Data']}"
                            fileName = message['Data']
                            self.interface.after(0, self.append_message, f'Recieving file {fileName}')
                            self.FileTransfer = True
                            start_time = time.time()
                        else:
                            msg = self.parse(data, True)['Data']
                            if msg != b"<END>":
                                if self.connected_nodes['ACK_number']-1 == message['Sequence number']:
                                    fileBytes += msg
                                    count += 1
                                    wholeSize += len(msg)
                                    print(f'Recieved fragment {count}, corrupted fragments {corrupted}')
                                    corrupted = 0
                                else:
                                    self.connected_nodes['ACK_number'] = message['Sequence number'] + 1
                            else:    
                                self.FileTransfer = False       
                                end_time = time.time()
                                elapsed_time = end_time - start_time
                                self.interface.after(0, self.append_message, f'[LISTEN] File received: {fileName} \n \t size {wholeSize} \n \t number of fragments: {count}, \n \t path: {self.rootDir} \n \t Transfer time: {elapsed_time}')
                                self.interface.update() 
                                try:
                                    with open(savePath, "wb") as f:
                                        f.write(fileBytes)
                                        f.close()
                                except:
                                    self.interface.after(0, self.append_message, f'[SERVER] Message not saved! Choose saving directory')

                           
                    else:
                        corrupted += 1
                else:
                    message = self.parse(data)
                    if int(message['Type']) == 1:
                        self.handshake(message,addr) 

                    elif int(message['Type']) == 3:
                        self.wait_response = message['Data']
                        self.watingEvent.set()
                    
                    elif int(message['Type']) == 5:
                        self.send_confirmation(message, False, False)

                    elif int(message['Type']) == 6:
                        if not termination:
                            print('Termination request recieved, sending confirmation')
                            self.interface.update()
                            termination = True
                            self.send_confirmation(message)
                        elif message['Data'] == '2':
                            print('Termination AKC recieved closig connection')
                            self.interface.update()
                            print('[Client] Connection safely terminated')
                            self.interface.update()
                            termination = False
                            self.socket.close()
                            

                    else:
                        if self.connected:  
                            if self.send_confirmation(message) == 0:
                                if not self.TextTransfer:
                                    wholeSizeMsg = 0
                                    countMsg = 0
                                    self.TextTransfer = True
                                    start_time = time.time()                               

                                if message['Data'] != "<END>":
                                    if self.connected_nodes['ACK_number']-1 == message['Sequence number']:
                                        textBytes += message['Data']
                                        countMsg += 1
                                        wholeSizeMsg += len(message['Data'])
                                        print(f'Recieved fragment {countMsg}, corrupted fragments {corruptedMsg}')
                                        corruptedMsg = 0
                                    else:
                                        self.connected_nodes['ACK_number'] = message['Sequence number'] + 1
                                else:    
                                    self.TextTransfer = False       
                                    end_time = time.time()
                                    elapsed_time = end_time - start_time
                                    self.interface.after(0, self.append_message, f'[LISTEN] Text received: {textBytes} \n \t size {wholeSizeMsg} \n \t number of fragments: {countMsg}, \n \t Transfer time: {elapsed_time}')
                                    self.interface.update() 
                                    textBytes = ""
                                    
                                    
                            else:
                                corruptedMsg += 1
                        else:
                            self.interface.after(0, self.append_message, f'[LISTEN] Unhandled message received: {message}')
                            self.interface.update() 
                            print(f'[LISTEN] Unhandled message received: {message}')
            except:
                print('Socket stopped recieving')
                self.interface.after(0, self.append_message, f'[SERVER] Connection Terminated')
                closeSignal.set()
                self.connected = False
                break

def start_listening(listening_port):
    main_node.listening_port = listening_port
    main_node.is_bound = True
    print(f'[SERVER] Started listening on port {main_node.listening_port}')
    main_node.socket.bind(('', int(main_node.listening_port)))
    listening_thread = threading.Thread(target=main_node.listen)
    listening_thread.start()

def send_message(target_ip, target_port):
    if main_node.is_bound:
        if not main_node.connected:
            main_node.target_ip = target_ip
            main_node.target_port = target_port
        main_node.send_message('AKC',2,0,0,0)

    else:
        print(f'[SYSTEM] Set listening port first')
    


def create_interface(interface, main_node):

    interface.title('client Node')

    tk.Label(interface, text="Listening port:").grid(row=0, column=0)
    listening_port_entry = tk.Entry(interface)
    listening_port_entry.grid(row=0, column=1)

    tk.Label(interface, text="Target IP:").grid(row=1, column=0)
    target_ip_entry = tk.Entry(interface)
    target_ip_entry.grid(row=1, column=1)

    tk.Label(interface, text="Target Port:").grid(row=2, column=0)
    target_port_entry = tk.Entry(interface)
    target_port_entry.grid(row=2, column=1)


    start_server_button = tk.Button(interface, text="Establish connection", command=lambda: send_message(target_ip_entry.get(), target_port_entry.get()))
    start_server_button.grid(row=5, column=1)
    start_server_button = tk.Button(interface, text="Start listening", command=lambda: start_listening(listening_port_entry.get()))
    start_server_button.grid(row=6, column=1)
    tk.mainloop()


interface = None
main_node = None


def start():
    global interface
    global main_node
    interface = tk.Tk()
    main_node = node(None,None,None)
    create_interface(interface, main_node)
    while not closeSignal.is_set():
        time.sleep(5)
    closeSignal.clear()
    main_node.connected = False
    del main_node

    start()

start()