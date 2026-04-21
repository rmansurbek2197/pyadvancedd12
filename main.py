class BinaryParser:
    def __init__(self, data):
        self.data = data

    def parse_tlv(self):
        result = []
        while self.data:
            tag = self.data[0]
            length = self.data[1]
            value = self.data[2:length+2]
            result.append((tag, length, value))
            self.data = self.data[length+2:]
        return result

    def parse_tlv_with_subtags(self):
        result = []
        while self.data:
            tag = self.data[0]
            length = self.data[1]
            value = self.data[2:length+2]
            subtags = []
            if length > 1 and value[0] == 0x01:
                subtags = self.parse_tlv(value[1:])
            result.append((tag, length, value, subtags))
            self.data = self.data[length+2:]
        return result

    def encode_tlv(self, tag, value):
        length = len(value)
        return bytes([tag, length]) + value

class TagLengthValue:
    def __init__(self, tag, length, value):
        self.tag = tag
        self.length = length
        self.value = value

    def encode(self):
        return bytes([self.tag, self.length]) + self.value

    def __str__(self):
        return f"Tag: {self.tag}, Length: {self.length}, Value: {self.value}"

def main():
    data = b'\x01\x02AB\x02\x03CDE'
    parser = BinaryParser(data)
    parsed_data = parser.parse_tlv()
    for tag, length, value in parsed_data:
        print(f"Tag: {tag}, Length: {length}, Value: {value}")
    encoded_data = parser.encode_tlv(0x01, b'AB')
    print(f"Encoded data: {encoded_data}")

    tlv = TagLengthValue(0x01, 2, b'AB')
    print(tlv)

    encoded_tlv = tlv.encode()
    print(f"Encoded tlv: {encoded_tlv}")

    parser = BinaryParser(encoded_tlv)
    parsed_tlv = parser.parse_tlv_with_subtags()
    for tag, length, value, subtags in parsed_tlv:
        print(f"Tag: {tag}, Length: {length}, Value: {value}, Subtags: {subtags}")

if __name__ == "__main__":
    main()